use super::common::{
    decode_base64_flexible, fragment_name, insert_str, insert_u64, parse_host_port,
    parse_method_password, parse_ss_userinfo, split_after_authority_query, strip_scheme_prefix,
    unsupported_kind,
};
use serde_norway::Mapping;

pub(crate) fn parse_ss(line: &str) -> Result<Mapping, String> {
    let rest = strip_scheme_prefix(line, "ss").ok_or_else(|| "ss scheme required".to_string())?;
    let (before_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (main_part, query) = split_after_authority_query(before_frag);
    check_ss_query(query)?;

    let (method, password, server, port) =
        if let Some((userinfo_part, server_part)) = main_part.rsplit_once('@') {
            let (method, password) = parse_ss_userinfo(userinfo_part)?;
            let (server, port) = parse_host_port(server_part, 8388)?;
            (method, password, server, port)
        } else {
            let decoded_bytes = decode_base64_flexible(main_part)
                .ok_or_else(|| "ss legacy payload is not valid base64".to_string())?;
            let decoded = String::from_utf8(decoded_bytes)
                .map_err(|_| "ss legacy payload is not valid UTF-8".to_string())?;
            let (decoded_main, decoded_query) = split_after_authority_query(&decoded);
            check_ss_query(decoded_query)?;
            let (userinfo, server_part) = decoded_main
                .rsplit_once('@')
                .ok_or_else(|| "ss legacy payload is missing '@'".to_string())?;
            let (method, password) = parse_method_password(userinfo, false)?;
            let (server, port) = parse_host_port(server_part, 8388)?;
            (method, password, server, port)
        };

    let fallback = format!("{server}:{port}");
    let mut map = Mapping::new();
    insert_str(&mut map, "name", fragment_name(frag, &fallback));
    insert_str(&mut map, "type", "ss");
    insert_str(&mut map, "server", server);
    insert_u64(&mut map, "port", u64::from(port));
    insert_str(&mut map, "cipher", method);
    insert_str(&mut map, "password", password);
    Ok(map)
}

fn check_ss_query(query: Option<&str>) -> Result<(), String> {
    let Some(query) = query else {
        return Ok(());
    };
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let key_lower = key.to_ascii_lowercase();
        if key_lower.is_empty() {
            continue;
        }
        if key_lower == "plugin" {
            if !value.trim().is_empty() {
                let plugin_name = value.split(';').next().unwrap_or(value.as_ref()).trim();
                return Err(unsupported_kind("ss", "plugin", plugin_name));
            }
        } else {
            return Err(unsupported_kind("ss", "parameter", &key_lower));
        }
    }
    Ok(())
}
