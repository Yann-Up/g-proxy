//! YAML composition of app-owned TUN/DNS fields after global/profile Merge layers.
//!
//! Owned overrides (`tun.strict-route`, `dns.ipv6`, `dns.enhanced-mode`, and `dns.nameserver` when
//! custom upstream DNS is non-empty) win over source and Merge values. `dns.fake-ip-filter` combines
//! `DEFAULT_FAKE_IP_FILTER` + merged profile/Merge entries + `custom_fake_ip_filter` in order with
//! case-insensitive deduplication, so baseline and user custom entries are never dropped and the
//! operation is idempotent when the service re-applies the snapshot on top of forward semantic YAML.

use std::collections::HashSet;

use serde_norway::{Mapping, Value};
use service_ipc::tun_dns::{DEFAULT_FAKE_IP_FILTER, MAX_COMPOSED_FAKE_IP_FILTER};

use crate::error::ConfigError;
use crate::settings::CoreSettingsSnapshot;

pub use service_ipc::tun_dns::{
    DEFAULT_DNS_ENHANCED_MODE, MAX_FAKE_IP_FILTER_APPEND, MAX_UPSTREAM_DNS,
};

pub fn default_fake_ip_filter() -> &'static [&'static str] {
    &DEFAULT_FAKE_IP_FILTER
}

fn push_unique_filter(out: &mut Vec<Value>, seen: &mut HashSet<String>, entry: &str) {
    if seen.insert(entry.to_ascii_lowercase()) {
        out.push(Value::String(entry.to_string()));
    }
}

pub fn apply_tun_dns_overrides(
    root: &mut Mapping,
    settings: &CoreSettingsSnapshot,
) -> Result<(), ConfigError> {
    settings.validate().map_err(ConfigError::InvalidSettings)?;

    let tun_key = Value::String("tun".into());
    let dns_key = Value::String("dns".into());

    let mut tun_map = match root.get(&tun_key) {
        None | Some(Value::Null) => Mapping::new(),
        Some(Value::Mapping(m)) => m.clone(),
        Some(_) => return Err(ConfigError::InvalidFieldType { field: "tun" }),
    };
    tun_map.insert(
        Value::String("strict-route".into()),
        Value::Bool(settings.tun_strict_route),
    );
    root.insert(tun_key, Value::Mapping(tun_map));

    let mut dns_map = match root.get(&dns_key) {
        None | Some(Value::Null) => Mapping::new(),
        Some(Value::Mapping(m)) => m.clone(),
        Some(_) => return Err(ConfigError::InvalidFieldType { field: "dns" }),
    };
    dns_map.insert(Value::String("ipv6".into()), Value::Bool(settings.dns_ipv6));
    dns_map.insert(
        Value::String("enhanced-mode".into()),
        Value::String(settings.dns_enhanced_mode.clone()),
    );

    let filter_key = Value::String("fake-ip-filter".into());
    let mut combined: Vec<Value> = Vec::new();
    let mut seen = HashSet::new();
    for entry in DEFAULT_FAKE_IP_FILTER {
        push_unique_filter(&mut combined, &mut seen, entry);
    }
    if let Some(raw) = dns_map.get(&filter_key)
        && !raw.is_null()
    {
        let seq = raw.as_sequence().ok_or(ConfigError::InvalidFieldType {
            field: "dns.fake-ip-filter",
        })?;
        for item in seq {
            let entry = item.as_str().ok_or(ConfigError::InvalidFieldType {
                field: "dns.fake-ip-filter",
            })?;
            push_unique_filter(&mut combined, &mut seen, entry);
        }
    }
    for entry in &settings.custom_fake_ip_filter {
        push_unique_filter(&mut combined, &mut seen, entry);
    }
    if combined.len() > MAX_COMPOSED_FAKE_IP_FILTER {
        return Err(ConfigError::InvalidSettings(
            "composed fake-ip-filter exceeds 1024 entry limit",
        ));
    }
    dns_map.insert(filter_key, Value::Sequence(combined));

    if !settings.upstream_dns.is_empty() {
        dns_map.insert(
            Value::String("nameserver".into()),
            Value::Sequence(
                settings
                    .upstream_dns
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );
    }

    root.insert(dns_key, Value::Mapping(dns_map));
    Ok(())
}
