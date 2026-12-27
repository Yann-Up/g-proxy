use super::*;

pub(super) fn item_name(item: &Value) -> Option<&str> {
    item.get("name").and_then(Value::as_str)
}

pub(super) fn is_terminal_rule(rule: &str) -> bool {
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

pub(super) fn check_no_duplicate_names(
    items: &[Value],
    section: &'static str,
) -> Result<(), ConfigError> {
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

pub(super) fn apply_named_directives(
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

    if let Some(tun) = map.get(Value::String("tun".into()))
        && !tun.is_null()
    {
        let tun_map = tun
            .as_mapping()
            .ok_or(ConfigError::InvalidFieldType { field: "tun" })?;
        if let Some(v) = tun_map.get(Value::String("strict-route".into()))
            && v.as_bool().is_none()
        {
            return Err(ConfigError::InvalidFieldType {
                field: "tun.strict-route",
            });
        }
    }
    if let Some(dns) = map.get(Value::String("dns".into()))
        && !dns.is_null()
    {
        let dns_map = dns
            .as_mapping()
            .ok_or(ConfigError::InvalidFieldType { field: "dns" })?;
        if let Some(v) = dns_map.get(Value::String("ipv6".into()))
            && v.as_bool().is_none()
        {
            return Err(ConfigError::InvalidFieldType { field: "dns.ipv6" });
        }
        if let Some(v) = dns_map.get(Value::String("enhanced-mode".into()))
            && !matches!(v.as_str(), Some("fake-ip" | "redir-host"))
        {
            return Err(ConfigError::InvalidFieldType {
                field: "dns.enhanced-mode",
            });
        }
        if let Some(v) = dns_map.get(Value::String("fake-ip-filter".into()))
            && !v.is_null()
        {
            let seq = v.as_sequence().ok_or(ConfigError::InvalidFieldType {
                field: "dns.fake-ip-filter",
            })?;
            if seq.len() > service_ipc::tun_dns::MAX_COMPOSED_FAKE_IP_FILTER
                || !seq.iter().all(|item| {
                    item.as_str().is_some_and(|s| {
                        !s.is_empty()
                            && s.len() <= service_ipc::tun_dns::MAX_FAKE_IP_FILTER_ENTRY_BYTES
                            && !s.chars().any(char::is_whitespace)
                            && !s.chars().any(char::is_control)
                    })
                })
            {
                return Err(ConfigError::InvalidFieldType {
                    field: "dns.fake-ip-filter",
                });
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
