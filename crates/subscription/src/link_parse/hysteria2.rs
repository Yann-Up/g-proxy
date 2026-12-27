use super::common::{
    apply_skip_cert_verify, check_allowed_query_params, clean_server_host, fragment_name,
    insert_str, insert_u64, percent_decode_credential, query_pairs_lower, raw_authority_userinfo,
    raw_query_value_strict, resolved_sni_param, unsupported_kind, validate_root_path,
};
use serde_norway::{Mapping, Value};
use url::Url;

pub(crate) fn parse_hysteria2(line: &str) -> Result<Mapping, String> {
    let url = Url::parse(line).map_err(|_| "invalid hysteria2 share URL".to_string())?;
    if !url.scheme().eq_ignore_ascii_case("hysteria2") && !url.scheme().eq_ignore_ascii_case("hy2")
    {
        return Err("invalid hysteria2 share URL scheme".to_string());
    }
    validate_root_path(&url, "hysteria2")?;
    let raw_userinfo = raw_authority_userinfo(line).unwrap_or_else(|| url.username());
    let raw_password = if url.username().is_empty() && url.password().is_some() {
        raw_userinfo.strip_prefix(':').unwrap_or(raw_userinfo)
    } else {
        raw_userinfo
    };
    let password = percent_decode_credential(raw_password, "hysteria2 password")?;
    if password.is_empty() {
        return Err("hysteria2 share link is missing a password".to_string());
    }
    let server = clean_server_host(url.host_str().ok_or("hysteria2 link missing host")?)?;
    let port = url.port().unwrap_or(443);
    if port == 0 {
        return Err("hysteria2 port must not be 0".to_string());
    }

    const HY2_QUERY_KEYS: &[&str] = &[
        "sni",
        "peer",
        "insecure",
        "allowinsecure",
        "obfs",
        "obfs-password",
        "alpn",
        "up",
        "down",
    ];
    let params = query_pairs_lower(&url)?;
    check_allowed_query_params(&params, "hysteria2", HY2_QUERY_KEYS)?;
    let sni = resolved_sni_param(&params)?;

    let obfs_raw = params.get("obfs").map(|s| s.trim()).unwrap_or("");
    let obfs_password =
        raw_query_value_strict(url.query(), "obfs-password", "hysteria2 obfs-password")?;
    let obfs_password_ref = obfs_password.as_deref().unwrap_or("");
    let mut obfs_opts: Option<(&str, &str)> = None;
    if !obfs_raw.is_empty() {
        if !obfs_raw.eq_ignore_ascii_case("salamander") {
            return Err(unsupported_kind("hysteria2", "obfs type", obfs_raw));
        }
        if obfs_password_ref.is_empty() {
            return Err(
                "hysteria2 'obfs=salamander' requires non-empty 'obfs-password'".to_string(),
            );
        }
        obfs_opts = Some(("salamander", obfs_password_ref));
    } else if !obfs_password_ref.is_empty() {
        return Err("hysteria2 'obfs-password' requires 'obfs=salamander'".to_string());
    }

    let alpn = match params.get("alpn") {
        Some(raw) if !raw.trim().is_empty() => Some(parse_alpn_list(raw)?),
        _ => None,
    };

    let mut bandwidth: Vec<(&str, String)> = Vec::new();
    for key in ["up", "down"] {
        if let Some(raw) = params.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            if raw.len() > 32
                || !raw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.'))
                || !raw.bytes().any(|b| b.is_ascii_digit())
            {
                return Err(format!("hysteria2 '{key}' bandwidth value is invalid"));
            }
            bandwidth.push((key, raw.to_string()));
        }
    }

    let fallback = format!("{server}:{port}");
    let frag = url.fragment().map(str::to_string);
    let mut map = Mapping::new();
    insert_str(&mut map, "name", fragment_name(frag.as_deref(), &fallback));
    insert_str(&mut map, "type", "hysteria2");
    insert_str(&mut map, "password", password);
    insert_str(&mut map, "server", server);
    insert_u64(&mut map, "port", u64::from(port));
    if let Some(sni) = sni {
        insert_str(&mut map, "sni", sni);
    }
    apply_skip_cert_verify(&params, &mut map)?;
    if let Some((kind, pw)) = obfs_opts {
        insert_str(&mut map, "obfs", kind);
        insert_str(&mut map, "obfs-password", pw);
    }
    if let Some(entries) = alpn {
        map.insert(Value::String("alpn".into()), Value::Sequence(entries));
    }
    for (key, val) in bandwidth {
        insert_str(&mut map, key, val);
    }
    Ok(map)
}

pub(crate) fn parse_alpn_list(raw: &str) -> Result<Vec<Value>, String> {
    let mut entries = Vec::new();
    for item in raw.split(',').map(str::trim) {
        if item.is_empty() {
            continue;
        }
        if item.len() > 64
            || !item
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
        {
            return Err("share link 'alpn' entry is invalid".to_string());
        }
        entries.push(Value::String(item.to_string()));
    }
    if entries.is_empty() {
        return Err("share link 'alpn' parameter has no entries".to_string());
    }
    Ok(entries)
}
