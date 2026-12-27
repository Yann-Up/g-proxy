use super::*;
use core_manager::merge::deep_merge;
use core_manager::subscription::ParseLimits;
use core_manager::yaml_bounds::parse_yaml_value_bounded;
use serde_norway::{Mapping, Value};
use service_ipc::{CoreSettingsSnapshot, ServiceError};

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

pub(super) fn apply_forced_fields(
    map: &mut Mapping,
    snapshot: &CoreSettingsSnapshot,
    actual_mixed_port: u16,
) {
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
    sanitize_dangerous_config_fields(map);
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
}

pub(super) fn apply_tun_dns_defaults(
    map: &mut Mapping,
    dns_existing: Option<Mapping>,
    force_tun: bool,
) -> Result<(), ServiceError> {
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
    Ok(())
}
