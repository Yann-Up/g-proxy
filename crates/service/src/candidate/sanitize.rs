use super::*;

pub(super) const INLINE_PEM_KEYS: [&str; 4] = [
    "certificate",
    "private-key",
    "client-certificate",
    "client-private-key",
];

pub(super) const MAX_INLINE_PEM_BYTES: usize = 256 * 1024;

pub(super) fn is_valid_inline_pem(s: &str) -> bool {
    s.len() <= MAX_INLINE_PEM_BYTES
        && s.starts_with("-----BEGIN")
        && s.contains("-----END")
        && s.is_ascii()
        && !s
            .bytes()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\r' | b'\n'))
}

pub(super) fn is_inline_pem_or_list(v: &Value) -> bool {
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

pub(super) fn reject_non_inline_certs(item: &Mapping, context: &str) -> Result<(), ServiceError> {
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

pub(super) fn validate_http_provider_url(
    prov_map: &Mapping,
    section: &str,
) -> Result<(), ServiceError> {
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

pub(super) fn validate_proxy_provider_payload(prov_map: &Mapping) -> Result<(), ServiceError> {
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

pub(super) fn validate_no_arbitrary_listeners(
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
