use serde_norway::{Mapping, Value};
use sha2::{Digest, Sha256};

use crate::error::{ConfigError, ParseError};
use crate::settings::CoreSettingsSnapshot;
use crate::subscription::{ParseLimits, check_value_bounds, direct_only_template};
pub use crate::yaml_bounds::parse_yaml_value_bounded;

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
    - '*.lan'
    - '*.local'
    - localhost.ptlogin2.qq.com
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

fn item_name(item: &Value) -> Option<&str> {
    item.get("name").and_then(Value::as_str)
}

fn is_terminal_rule(rule: &str) -> bool {
    let head = rule.split(',').next().unwrap_or("").trim();
    head.eq_ignore_ascii_case("MATCH") || head.eq_ignore_ascii_case("FINAL")
}

pub fn apply_merge_layer(
    source: &Value,
    merge: &Value,
) -> Result<(Value, Vec<ConfigNotice>), ConfigError> {
    if !merge.is_mapping() {
        return Err(ConfigError::NotMapping { layer: "merge" });
    }
    let empty = Mapping::new();
    let source_map = source
        .as_mapping()
        .ok_or(ConfigError::NotMapping { layer: "source" })?;
    let merge_map = merge.as_mapping().unwrap_or(&empty);

    let mut notices = Vec::new();
    for key in APP_OWNED_MERGE_FIELDS {
        if merge_map.contains_key(Value::String(key.to_string())) {
            notices.push(ConfigNotice::IgnoredMergeOwnedField { field: key });
        }
    }

    let mut filtered_merge = Mapping::new();
    for (k, v) in merge_map {
        let skip_owned = k.as_str().is_some_and(is_app_owned_merge_key);
        let is_ext = k.as_str().is_some_and(|s| EXTENSION_KEYS.contains(&s));
        if !skip_owned && !is_ext {
            filtered_merge.insert(k.clone(), v.clone());
        }
    }

    let mut result_map = match deep_merge(
        &Value::Mapping(source_map.clone()),
        &Value::Mapping(filtered_merge),
    ) {
        Value::Mapping(m) => m,
        _ => return Err(ConfigError::NotMapping { layer: "merged" }),
    };
    for ext in EXTENSION_KEYS {
        result_map.remove(Value::String(ext.to_string()));
    }

    let mut rule_items_prepend: Vec<Value> = Vec::new();
    let mut rule_items_append: Vec<Value> = Vec::new();
    let mut proxies_prepend: Vec<Value> = Vec::new();
    let mut proxies_append: Vec<Value> = Vec::new();
    let mut groups_prepend: Vec<Value> = Vec::new();
    let mut groups_append: Vec<Value> = Vec::new();

    for (key, bucket) in [
        ("prepend-rules", &mut rule_items_prepend),
        ("append-rules", &mut rule_items_append),
        ("prepend-proxies", &mut proxies_prepend),
        ("append-proxies", &mut proxies_append),
        ("prepend-proxy-groups", &mut groups_prepend),
        ("append-proxy-groups", &mut groups_append),
    ] {
        let Some(raw) = merge_map.get(Value::String(key.to_string())) else {
            continue;
        };
        let seq = raw
            .as_sequence()
            .ok_or(ConfigError::ExtensionNotSequence { key })?;
        for (index, item) in seq.iter().enumerate() {
            let valid = if key.ends_with("-rules") {
                item.as_str().is_some_and(|s| !s.trim().is_empty())
            } else {
                item_name(item).is_some_and(|n| !n.is_empty())
            };
            if !valid {
                return Err(ConfigError::ExtensionItemInvalid {
                    directive: key,
                    index,
                });
            }
            bucket.push(item.clone());
        }
    }

    check_no_duplicate_names(&proxies_prepend, "proxies")?;
    check_no_duplicate_names(&proxies_append, "proxies")?;
    let mut all_proxy_names = proxies_prepend.clone();
    all_proxy_names.extend(proxies_append.clone());
    check_no_duplicate_names(&all_proxy_names, "proxies")?;

    check_no_duplicate_names(&groups_prepend, "proxy-groups")?;
    check_no_duplicate_names(&groups_append, "proxy-groups")?;
    let mut all_group_names = groups_prepend.clone();
    all_group_names.extend(groups_append.clone());
    check_no_duplicate_names(&all_group_names, "proxy-groups")?;

    let merged = Value::Mapping(result_map);
    let mut out = merged.as_mapping().cloned().unwrap_or_default();

    if !rule_items_prepend.is_empty() || !rule_items_append.is_empty() {
        let existing = out
            .get("rules")
            .and_then(Value::as_sequence)
            .cloned()
            .unwrap_or_default();
        let mut combined =
            Vec::with_capacity(rule_items_prepend.len() + existing.len() + rule_items_append.len());
        combined.extend(rule_items_prepend);
        combined.extend(existing);
        if !rule_items_append.is_empty() {
            let last_is_terminal = combined
                .last()
                .and_then(Value::as_str)
                .is_some_and(is_terminal_rule);
            if last_is_terminal {
                let insert_at = combined.len() - 1;
                for (offset, item) in rule_items_append.into_iter().enumerate() {
                    combined.insert(insert_at + offset, item);
                }
            } else {
                combined.extend(rule_items_append);
            }
        }
        out.insert(Value::String("rules".into()), Value::Sequence(combined));
    }

    apply_named_directives(&mut out, "proxies", proxies_prepend, proxies_append)?;
    apply_named_directives(&mut out, "proxy-groups", groups_prepend, groups_append)?;

    Ok((Value::Mapping(out), notices))
}

fn check_no_duplicate_names(items: &[Value], section: &'static str) -> Result<(), ConfigError> {
    let mut seen = std::collections::HashSet::new();
    for item in items {
        if let Some(name) = item_name(item)
            && !seen.insert(name.to_string())
        {
            return Err(ConfigError::DuplicateDirectiveName {
                section,
                name: name.to_string(),
            });
        }
    }
    Ok(())
}

fn apply_named_directives(
    out: &mut Mapping,
    section: &str,
    prepend: Vec<Value>,
    append: Vec<Value>,
) -> Result<(), ConfigError> {
    if prepend.is_empty() && append.is_empty() {
        return Ok(());
    }
    let existing = out
        .get(Value::String(section.to_string()))
        .and_then(Value::as_sequence)
        .cloned()
        .unwrap_or_default();
    let mut names_to_remove = std::collections::HashSet::new();
    for item in prepend.iter().chain(append.iter()) {
        if let Some(n) = item_name(item) {
            names_to_remove.insert(n.to_string());
        }
    }
    let mut list: Vec<Value> = prepend;
    list.extend(
        existing
            .into_iter()
            .filter(|item| item_name(item).is_none_or(|n| !names_to_remove.contains(n))),
    );
    list.extend(append);
    out.insert(Value::String(section.to_string()), Value::Sequence(list));
    Ok(())
}

pub fn validate_static_config(value: &Value) -> Result<(), ConfigError> {
    let map = value
        .as_mapping()
        .ok_or(ConfigError::NotMapping { layer: "merged" })?;

    for field in ["mixed-port", "port", "socks-port"] {
        if let Some(v) = map.get(Value::String(field.to_string())) {
            let Some(port) = v.as_u64() else {
                return Err(ConfigError::InvalidFieldType { field });
            };
            if port > u64::from(u16::MAX) || (field == "mixed-port" && port != 0 && port < 1024) {
                return Err(ConfigError::InvalidFieldType { field });
            }
        }
    }

    {
        let key = "rules";
        if let Some(v) = map.get(Value::String(key.to_string())) {
            let seq = v
                .as_sequence()
                .ok_or(ConfigError::InvalidFieldType { field: "rules" })?;
            if !seq.iter().all(|r| r.as_str().is_some()) {
                return Err(ConfigError::InvalidFieldType { field: "rules" });
            }
        }
    }

    let mut proxy_names = std::collections::HashSet::new();
    if let Some(proxies) = map.get(Value::String("proxies".into())) {
        let seq = proxies
            .as_sequence()
            .ok_or(ConfigError::InvalidFieldType { field: "proxies" })?;
        for item in seq {
            let name = item_name(item).ok_or(ConfigError::InvalidFieldType { field: "proxies" })?;
            if !proxy_names.insert(name.to_string()) {
                return Err(ConfigError::DuplicateItemName {
                    section: "proxies",
                    name: name.to_string(),
                });
            }
        }
    }

    let provider_names: std::collections::HashSet<String> = map
        .get(Value::String("proxy-providers".into()))
        .and_then(Value::as_mapping)
        .map(|m| {
            m.keys()
                .filter_map(|k| k.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let mut group_names = std::collections::HashSet::new();
    let mut groups = Vec::new();
    if let Some(groups_val) = map.get(Value::String("proxy-groups".into())) {
        let seq = groups_val
            .as_sequence()
            .ok_or(ConfigError::InvalidFieldType {
                field: "proxy-groups",
            })?;
        for group in seq {
            let name = item_name(group).ok_or(ConfigError::InvalidFieldType {
                field: "proxy-groups",
            })?;
            if !group_names.insert(name.to_string()) {
                return Err(ConfigError::DuplicateItemName {
                    section: "proxy-groups",
                    name: name.to_string(),
                });
            }
            groups.push((name.to_string(), group));
        }
    }

    for (group_name, group) in &groups {
        if let Some(use_val) = group.get("use") {
            let use_seq = use_val
                .as_sequence()
                .ok_or(ConfigError::InvalidFieldType { field: "use" })?;
            for provider in use_seq {
                let pname = provider
                    .as_str()
                    .ok_or(ConfigError::InvalidFieldType { field: "use" })?;
                if !provider_names.contains(pname) {
                    return Err(ConfigError::MissingProvider {
                        group: group_name.clone(),
                        provider: pname.to_string(),
                    });
                }
            }
            // Dynamic provider nodes are not statically expanded (design §5.2).
            if let Some(members) = group.get("proxies").and_then(Value::as_sequence)
                && !members.iter().all(|m| m.as_str().is_some())
            {
                return Err(ConfigError::InvalidFieldType { field: "proxies" });
            }
            continue;
        }

        if let Some(members_val) = group.get("proxies") {
            let members = members_val
                .as_sequence()
                .ok_or(ConfigError::InvalidFieldType { field: "proxies" })?;
            for member in members {
                let target = member
                    .as_str()
                    .ok_or(ConfigError::InvalidFieldType { field: "proxies" })?;
                let known = BUILTIN_POLICIES.contains(&target)
                    || proxy_names.contains(target)
                    || group_names.contains(target);
                if !known {
                    return Err(ConfigError::InvalidReference {
                        group: group_name.clone(),
                        target: target.to_string(),
                    });
                }
            }
        }
    }

    Ok(())
}

pub fn generate_semantic_candidate(
    source_yaml: Option<&str>,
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
    let (merged_value, merge_hash) = match merge_yaml.map(str::trim).filter(|s| !s.is_empty()) {
        Some(text) => {
            let merge_value = parse_yaml_mapping(text, "merge", limits)?;
            let (merged, merge_notices) = apply_merge_layer(&source_value, &merge_value)?;
            notices.extend(merge_notices);
            (merged, Some(sha256_hex(text.as_bytes())))
        }
        None => (source_value, None),
    };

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
    Ok((yaml, notices, merge_hash))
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
    let (base_yaml, _, _) = generate_semantic_candidate(
        input.source_yaml.as_deref(),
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
mod tests {
    use super::*;
    use serde_json::json;

    fn v(yaml: &str) -> Value {
        serde_norway::from_str(yaml).unwrap()
    }

    #[test]
    fn deep_merge_rules_match_spec() {
        let low = v("a: 1\nmap:\n  x: 1\n  y: 2\nlist: [1, 2, 3]\n");
        let high = v("a: 2\nmap:\n  y: 9\n  z: 3\nlist: [4]\n");
        let merged = deep_merge(&low, &high);
        assert_eq!(
            serde_json::to_value(&merged).unwrap(),
            json!({"a": 2, "map": {"x": 1, "y": 9, "z": 3}, "list": [4]})
        );
    }

    #[test]
    fn directives_insert_dedupe_and_strip_keys() {
        let source = v(
            "proxies:\n  - {name: A, type: ss}\n  - {name: B, type: ss}\n  - {name: C, type: ss}\n\
             proxy-groups:\n  - {name: G1, type: select, proxies: [A, DIRECT]}\n  - {name: G2, type: select, proxies: [B]}\n\
             rules:\n  - DOMAIN,example.com,A\n  - MATCH,Proxy\n",
        );
        let merge = v("prepend-rules:\n  - DOMAIN-SUFFIX,company.com,DIRECT\n\
             append-rules:\n  - DOMAIN-SUFFIX,example.org,DIRECT\n\
             prepend-proxies:\n  - {name: B, type: vmess, tag: high}\n\
             append-proxies:\n  - {name: D, type: ss}\n\
             prepend-proxy-groups:\n  - {name: G2, type: select, proxies: [C]}\n\
             append-proxy-groups:\n  - {name: G3, type: select, proxies: [D]}\n\
             mixed-port: 9999\nallow-lan: true\n");
        let (merged, notices) = apply_merge_layer(&source, &merge).unwrap();
        let m = merged.as_mapping().unwrap();
        for key in EXTENSION_KEYS {
            assert!(!m.contains_key(Value::String(key.into())));
        }
        let rules: Vec<_> = m
            .get("rules")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap())
            .collect();
        assert_eq!(
            rules,
            vec![
                "DOMAIN-SUFFIX,company.com,DIRECT",
                "DOMAIN,example.com,A",
                "DOMAIN-SUFFIX,example.org,DIRECT",
                "MATCH,Proxy"
            ]
        );
        let proxies = m.get("proxies").unwrap().as_sequence().unwrap();
        assert_eq!(item_name(&proxies[0]), Some("B"));
        assert_eq!(
            proxies[0].get("type").and_then(Value::as_str),
            Some("vmess")
        );
        assert_eq!(item_name(&proxies[1]), Some("A"));
        assert_eq!(item_name(&proxies[2]), Some("C"));
        assert_eq!(item_name(&proxies[3]), Some("D"));
        assert_eq!(proxies.len(), 4);

        let groups = m.get("proxy-groups").unwrap().as_sequence().unwrap();
        assert_eq!(item_name(&groups[0]), Some("G2"));
        assert_eq!(item_name(&groups[1]), Some("G1"));
        assert_eq!(item_name(&groups[2]), Some("G3"));

        assert!(notices.contains(&ConfigNotice::IgnoredMergeOwnedField {
            field: "mixed-port"
        }));
        assert!(notices.contains(&ConfigNotice::IgnoredMergeOwnedField { field: "allow-lan" }));
        assert_eq!(m.get("mixed-port"), None);
        assert_eq!(m.get("allow-lan"), None);
    }

    #[test]
    fn duplicate_directive_names_rejected() {
        let source = v("proxies: []\nrules: [MATCH,DIRECT]\n");
        let dup_within = v("prepend-proxies:\n  - {name: X}\n  - {name: X}\n");
        assert!(matches!(
            apply_merge_layer(&source, &dup_within),
            Err(ConfigError::DuplicateDirectiveName { .. })
        ));
        let dup_across = v("prepend-proxies:\n  - {name: X}\nappend-proxies:\n  - {name: X}\n");
        assert!(matches!(
            apply_merge_layer(&source, &dup_across),
            Err(ConfigError::DuplicateDirectiveName { .. })
        ));
    }

    #[test]
    fn static_reference_and_provider_checks() {
        let bad = v(
            "proxies: [{name: A}]\nproxy-groups:\n  - name: G\n    type: select\n    proxies: [Missing]\n",
        );
        assert!(matches!(
            validate_static_config(&bad),
            Err(ConfigError::InvalidReference { .. })
        ));
        let builtin = v(
            "proxies: []\nproxy-groups:\n  - name: G\n    type: select\n    proxies: [DIRECT, REJECT, GLOBAL]\n",
        );
        assert!(validate_static_config(&builtin).is_ok());

        let dyn_ok = v(
            "proxies: []\nproxy-providers:\n  prov1:\n    type: http\nproxy-groups:\n  - name: G\n    type: select\n    use: [prov1]\n    proxies: [ProviderNodeFromUpstream]\n",
        );
        assert!(validate_static_config(&dyn_ok).is_ok());
        let dyn_bad =
            v("proxies: []\nproxy-groups:\n  - name: G\n    type: select\n    use: [nope]\n");
        assert!(matches!(
            validate_static_config(&dyn_bad),
            Err(ConfigError::MissingProvider { .. })
        ));
    }

    #[test]
    fn semantic_and_host_layers_enforce_ownership_and_loopback() {
        let source_yaml: String = "mixed-port: 1111\nexternal-controller: 0.0.0.0:9090\nsecret: attacker\ntun:\n  enable: true\n  stack: system\nmode: global\nallow-lan: true\nproxies:\n  - {name: N1, type: ss, server: example.com, port: 8388}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [N1, DIRECT]}\nrules: [MATCH,Proxy]\n".to_string();
        let settings = CoreSettingsSnapshot {
            mixed_port: 17890,
            controller_port: 29090,
            allow_lan: false,
            mode: "rule".to_string(),
            log_level: "warning".to_string(),
        };
        let (semantic, notices, _) = generate_semantic_candidate(
            Some(&source_yaml),
            None,
            &settings,
            &ParseLimits::default(),
        )
        .unwrap();
        assert!(
            !semantic.contains("attacker"),
            "semantic candidate kept source secret"
        );
        let sv: Value = serde_norway::from_str(&semantic).unwrap();
        assert_eq!(sv.get("mixed-port").and_then(Value::as_u64), Some(17890));
        assert_eq!(sv.get("mode").and_then(Value::as_str), Some("rule"));
        assert_eq!(sv.get("allow-lan").and_then(Value::as_bool), Some(false));
        assert_eq!(sv.get("log-level").and_then(Value::as_str), Some("warning"));
        assert_eq!(
            sv.get("tun")
                .unwrap()
                .get("enable")
                .and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            sv.get("tun").unwrap().get("stack").and_then(Value::as_str),
            Some("system")
        );
        assert!(sv.get("secret").is_none());
        assert!(sv.get("external-controller").is_none());
        assert!(notices.contains(&ConfigNotice::ForcedOrdinaryNonTun));

        let final_bytes = inject_host_runtime(&semantic, 29091, "local-secret-64").unwrap();
        let fv: Value = serde_norway::from_slice(&final_bytes).unwrap();
        assert_eq!(
            fv.get("external-controller").and_then(Value::as_str),
            Some("127.0.0.1:29091")
        );
        assert_eq!(
            fv.get("secret").and_then(Value::as_str),
            Some("local-secret-64")
        );
        assert_eq!(fv.get("mixed-port").and_then(Value::as_u64), Some(17890));
    }

    #[test]
    fn dangerous_merge_fields_are_sanitized_from_merge_and_source() {
        let source = v(
            "external-controller-tls: 0.0.0.0:9443\nexternal-ui: /tmp/ui\nredir-port: 7892\ntproxy-port: 7893\nlisteners:\n  - {name: extra, type: http, port: 18080}\nproxies: []\n",
        );
        let merge = v(
            "external-controller-tls: 127.0.0.1:9443\nexternal-ui: ./evil\nexternal-ui-name: custom\nexternal-ui-url: https://evil.example/ui.zip\nexternal-ui-custom: extra\nredir-port: 17892\ntproxy-port: 17893\nlisteners:\n  - {name: m, type: socks, port: 11080, listen: 0.0.0.0}\n",
        );
        let (merge_only_layered, _) = apply_merge_layer(&v("proxies: []\n"), &merge).unwrap();
        let mol = merge_only_layered.as_mapping().unwrap();
        for key in [
            "external-controller-tls",
            "external-ui",
            "external-ui-name",
            "external-ui-url",
            "external-ui-custom",
            "redir-port",
            "tproxy-port",
            "listeners",
        ] {
            assert!(
                !mol.contains_key(Value::String(key.to_string())),
                "merge layer kept {key}"
            );
        }

        let (_, notices) = apply_merge_layer(&source, &merge).unwrap();
        for key in [
            "external-controller-tls",
            "external-ui",
            "external-ui-name",
            "external-ui-url",
            "redir-port",
            "tproxy-port",
            "listeners",
        ] {
            assert!(notices.contains(&ConfigNotice::IgnoredMergeOwnedField { field: key }));
        }

        let settings = CoreSettingsSnapshot {
            mixed_port: 17890,
            controller_port: 19090,
            allow_lan: false,
            mode: "rule".to_string(),
            log_level: "info".to_string(),
        };
        let (semantic, _, _) = generate_semantic_candidate(
            Some(&serde_norway::to_string(&source).unwrap()),
            Some(&serde_norway::to_string(&merge).unwrap()),
            &settings,
            &ParseLimits::default(),
        )
        .unwrap();
        let sv: Value = serde_norway::from_str(&semantic).unwrap();
        let sm = sv.as_mapping().unwrap();
        for key in [
            "external-controller-tls",
            "external-ui",
            "external-ui-name",
            "external-ui-url",
            "listeners",
            "secret",
            "external-controller",
        ] {
            assert!(sm.get(key).is_none(), "semantic candidate kept {key}");
        }
        assert_eq!(sm.get("redir-port").and_then(Value::as_u64), Some(0));
        assert_eq!(sm.get("tproxy-port").and_then(Value::as_u64), Some(0));
        assert_eq!(sm.get("port").and_then(Value::as_u64), Some(0));
        assert_eq!(sm.get("socks-port").and_then(Value::as_u64), Some(0));

        let host = inject_host_runtime(&semantic, 29090, "s3cr3t").unwrap();
        let hv: Value = serde_norway::from_slice(&host).unwrap();
        assert!(hv.get("external-controller-tls").is_none());
        assert!(hv.get("external-ui").is_none());
        assert_eq!(
            hv.get("external-controller").and_then(Value::as_str),
            Some("127.0.0.1:29090")
        );
    }

    #[test]
    fn ordinary_candidate_strips_dangerous_fields_and_forces_geo_auto_update_false() {
        let source_yaml = r#"
script: ./evil.lua
tunnels:
  - name: evil-tunnel
    type: tcp
    port: 4444
tuic-server:
  listen: 0.0.0.0:1443
geox-url:
  geoip: http://169.254.169.254/geoip.metadb
geo-update-interval: 1
geo-auto-update: true
external-controller-cors:
  allow-origins: ['*']
external-controller-tls: 0.0.0.0:9443
proxies:
  - {name: N1, type: ss, server: example.com, port: 8388}
proxy-groups:
  - {name: Proxy, type: select, proxies: [N1, DIRECT]}
rules:
  - MATCH,Proxy
tun:
  stack: system
"#;
        let settings = CoreSettingsSnapshot {
            mixed_port: 17890,
            controller_port: 29090,
            allow_lan: false,
            mode: "rule".to_string(),
            log_level: "info".to_string(),
        };
        let (semantic, _, _) = generate_semantic_candidate(
            Some(source_yaml),
            None,
            &settings,
            &ParseLimits::default(),
        )
        .unwrap();
        let sv: Value = parse_yaml_value_bounded(&semantic, &ParseLimits::default()).unwrap();
        let map = sv.as_mapping().unwrap();
        for key in [
            "script",
            "tunnels",
            "tuic-server",
            "geox-url",
            "geo-update-interval",
            "external-controller-cors",
            "external-controller-tls",
        ] {
            assert!(map.get(key).is_none(), "semantic candidate kept {key}");
        }
        assert_eq!(
            sv.get("geo-auto-update").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            sv.get("rules").and_then(Value::as_sequence).map(Vec::len),
            Some(1)
        );
        assert_eq!(
            sv.get("tun")
                .and_then(|t| t.get("stack"))
                .and_then(Value::as_str),
            Some("system")
        );
    }

    #[test]
    fn shared_rehost_final_yaml_rehosts_ports_and_strips_controller_leftovers() {
        let stored = b"mixed-port: 1111\nexternal-controller: 127.0.0.1:1\nexternal-controller-tls: 0.0.0.0:9443\nexternal-controller-unix: /tmp/x.sock\nexternal-controller-pipe: '\\\\.\\pipe\\old'\nsecret: old-secret\nrules:\n  - MATCH,DIRECT\n";
        let out = rehost_final_yaml(stored, 39091, 37891, "fresh-secret").unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("old-secret"));
        assert!(!text.contains("9443"));
        assert!(!text.contains("pipe"));
        let value: Value = serde_norway::from_str(&text).unwrap();
        assert_eq!(value.get("mixed-port").and_then(Value::as_u64), Some(37891));
        assert_eq!(
            value.get("external-controller").and_then(Value::as_str),
            Some("127.0.0.1:39091")
        );
        assert_eq!(
            value.get("secret").and_then(Value::as_str),
            Some("fresh-secret")
        );
        assert_eq!(
            value
                .get("rules")
                .and_then(Value::as_sequence)
                .map(Vec::len),
            Some(1)
        );
        assert!(rehost_final_yaml(stored, 80, 37891, "s").is_err());
        assert!(rehost_final_yaml(stored, 39091, 80, "s").is_err());
    }

    #[test]
    fn forward_candidate_and_group_names_match_host_contract() {
        use crate::settings::CoreSettingsSnapshot;
        use crate::supervisor::CandidateInput;
        use crate::transaction::CommittedMetadataHost;

        let input = CandidateInput {
            source_yaml: Some(
                "tun:\n  stack: system\n  mtu: 9000\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [DIRECT]\n  - name: Media\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,Proxy\n"
                    .to_string(),
            ),
            merge_yaml: None,
            settings: CoreSettingsSnapshot::default(),
            profile_id: None,
            source_revision: None,
            settings_revision: 0,
            op_seq: 1,
        };
        assert_eq!(
            extract_group_names(
                "proxy-groups:\n  - {name: Proxy}\n  - {name: Proxy}\n  - {name: Media}\n"
            )
            .unwrap(),
            vec!["Proxy".to_string(), "Media".to_string()]
        );
        let local =
            generate_forward_semantic_candidate(&input, CommittedMetadataHost::Local, "gvisor")
                .unwrap();
        let local_v = parse_yaml_mapping(&local, "test", &ParseLimits::default()).unwrap();
        assert_eq!(
            local_v
                .get("tun")
                .and_then(|v| v.get("stack"))
                .and_then(Value::as_str),
            Some("system")
        );

        let service =
            generate_forward_semantic_candidate(&input, CommittedMetadataHost::Service, "gvisor")
                .unwrap();
        let sv = parse_yaml_mapping(&service, "test", &ParseLimits::default()).unwrap();
        let tun = sv.get("tun").unwrap();
        assert_eq!(tun.get("enable").and_then(Value::as_bool), Some(true));
        assert_eq!(tun.get("stack").and_then(Value::as_str), Some("gvisor"));
        assert_eq!(tun.get("mtu").and_then(Value::as_u64), Some(9000));
        assert_eq!(
            sv.get("dns")
                .and_then(|d| d.get("enable"))
                .and_then(Value::as_bool),
            Some(true)
        );
    }
}
