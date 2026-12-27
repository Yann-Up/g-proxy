use std::collections::BTreeMap;

use super::common::{
    apply_skip_cert_verify, check_allowed_query_params, clean_server_host, fragment_name,
    insert_str, insert_u64, percent_decode_credential, query_pairs_lower, resolved_sni_param,
    unsupported_kind, validate_root_path,
};
use crate::link_parse::hysteria2::parse_alpn_list;
use serde_norway::{Mapping, Value};
use url::Url;

pub(crate) fn parse_tuic(line: &str) -> Result<Mapping, String> {
    let url = Url::parse(line).map_err(|_| "invalid tuic share URL".to_string())?;
    if !url.scheme().eq_ignore_ascii_case("tuic") {
        return Err("invalid tuic share URL scheme".to_string());
    }
    validate_root_path(&url, "tuic")?;
    let uuid = percent_decode_credential(url.username(), "tuic uuid")?;
    if uuid.trim().is_empty() {
        return Err("tuic share link is missing a uuid".to_string());
    }
    let raw_password = url
        .password()
        .ok_or("tuic share link is missing a password")?;
    let password = percent_decode_credential(raw_password, "tuic password")?;
    if password.is_empty() {
        return Err("tuic share link is missing a password".to_string());
    }
    let server = clean_server_host(url.host_str().ok_or("tuic link missing host")?)?;
    let port = url.port().unwrap_or(443);
    if port == 0 {
        return Err("tuic port must not be 0".to_string());
    }

    const TUIC_QUERY_KEYS: &[&str] = &[
        "sni",
        "peer",
        "insecure",
        "allowinsecure",
        "alpn",
        "congestion_control",
        "congestion-controller",
        "udp_relay_mode",
        "udp-relay-mode",
    ];
    let params = query_pairs_lower(&url)?;
    check_allowed_query_params(&params, "tuic", TUIC_QUERY_KEYS)?;
    let sni = resolved_sni_param(&params)?;

    let congestion = aliased_param(&params, "congestion_control", "congestion-controller")?;
    let mut congestion_value = None;
    if let Some(raw) = congestion
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match raw.to_ascii_lowercase().as_str() {
            "bbr" | "cubic" | "new_reno" => {
                congestion_value = Some(raw.to_ascii_lowercase());
            }
            other => return Err(unsupported_kind("tuic", "congestion controller", other)),
        }
    }

    let relay_mode = aliased_param(&params, "udp_relay_mode", "udp-relay-mode")?;
    let mut relay_value = None;
    if let Some(raw) = relay_mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match raw.to_ascii_lowercase().as_str() {
            "native" | "quic" => relay_value = Some(raw.to_ascii_lowercase()),
            other => return Err(unsupported_kind("tuic", "udp relay mode", other)),
        }
    }

    let alpn = match params.get("alpn") {
        Some(raw) if !raw.trim().is_empty() => Some(parse_alpn_list(raw)?),
        _ => None,
    };

    let fallback = format!("{server}:{port}");
    let frag = url.fragment().map(str::to_string);
    let mut map = Mapping::new();
    insert_str(&mut map, "name", fragment_name(frag.as_deref(), &fallback));
    insert_str(&mut map, "type", "tuic");
    insert_str(&mut map, "uuid", uuid);
    insert_str(&mut map, "password", password);
    insert_str(&mut map, "server", server);
    insert_u64(&mut map, "port", u64::from(port));
    if let Some(sni) = sni {
        insert_str(&mut map, "sni", sni);
    }
    apply_skip_cert_verify(&params, &mut map)?;
    if let Some(val) = congestion_value {
        insert_str(&mut map, "congestion-controller", val);
    }
    if let Some(val) = relay_value {
        insert_str(&mut map, "udp-relay-mode", val);
    }
    if let Some(entries) = alpn {
        map.insert(Value::String("alpn".into()), Value::Sequence(entries));
    }
    Ok(map)
}

fn aliased_param(
    params: &BTreeMap<String, String>,
    snake_key: &str,
    kebab_key: &str,
) -> Result<Option<String>, String> {
    let snake = params.get(snake_key).map(String::as_str);
    let kebab = params.get(kebab_key).map(String::as_str);
    match (snake, kebab) {
        (Some(a), Some(b)) => {
            let at = a.trim();
            let bt = b.trim();
            if !at.is_empty() && !bt.is_empty() && !at.eq_ignore_ascii_case(bt) {
                return Err(format!(
                    "conflicting '{snake_key}' and '{kebab_key}' parameters"
                ));
            }
            if !at.is_empty() {
                Ok(Some(at.to_string()))
            } else {
                Ok(Some(bt.to_string()))
            }
        }
        (Some(a), None) => Ok(Some(a.trim().to_string())),
        (None, Some(b)) => Ok(Some(b.trim().to_string())),
        (None, None) => Ok(None),
    }
}
