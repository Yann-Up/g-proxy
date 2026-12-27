use super::common::{
    apply_skip_cert_verify, check_allowed_query_params, clean_server_host, fragment_name,
    insert_bool, insert_str, insert_u64, parse_query_bool, percent_decode_credential,
    query_pairs_lower, validate_root_path,
};
use serde_norway::Mapping;
use url::Url;

pub(crate) fn parse_socks5(line: &str) -> Result<Mapping, String> {
    let url = Url::parse(line).map_err(|_| "invalid socks5 share URL".to_string())?;
    if !url.scheme().eq_ignore_ascii_case("socks5") {
        return Err("invalid socks5 share URL scheme".to_string());
    }
    validate_root_path(&url, "socks5")?;
    let server = clean_server_host(url.host_str().ok_or("socks5 link missing host")?)?;
    let port = url.port().unwrap_or(1080);
    if port == 0 {
        return Err("socks5 port must not be 0".to_string());
    }

    let username = percent_decode_credential(url.username(), "socks5 username")?;
    let password = match url.password() {
        Some(raw) => Some(percent_decode_credential(raw, "socks5 password")?),
        None => None,
    };
    if username.is_empty() && password.is_some() {
        return Err("socks5 share link has a password without a username".to_string());
    }

    const SOCKS5_QUERY_KEYS: &[&str] = &["udp", "insecure", "allowinsecure"];
    let params = query_pairs_lower(&url)?;
    check_allowed_query_params(&params, "socks5", SOCKS5_QUERY_KEYS)?;
    let udp = match params.get("udp") {
        Some(raw) => parse_query_bool(raw)?,
        None => true,
    };

    let fallback = format!("{server}:{port}");
    let frag = url.fragment().map(str::to_string);
    let mut map = Mapping::new();
    insert_str(&mut map, "name", fragment_name(frag.as_deref(), &fallback));
    insert_str(&mut map, "type", "socks5");
    insert_str(&mut map, "server", server);
    insert_u64(&mut map, "port", u64::from(port));
    if !username.is_empty() {
        insert_str(&mut map, "username", username);
    }
    if let Some(pw) = password.filter(|p| !p.is_empty()) {
        insert_str(&mut map, "password", pw);
    }
    insert_bool(&mut map, "udp", udp);
    apply_skip_cert_verify(&params, &mut map)?;
    Ok(map)
}
