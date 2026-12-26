use super::common::{
    apply_skip_cert_verify, build_ws_opts, check_allowed_query_params, clean_server_host,
    fragment_name, has_nonempty_param, insert_mapping, insert_str, insert_u64, query_pairs_lower,
    raw_authority_userinfo, resolved_sni_param, unsupported_kind,
};
use percent_encoding::percent_decode_str;
use serde_norway::Mapping;
use url::Url;

pub(crate) fn parse_trojan(line: &str) -> Result<Mapping, String> {
    let url = Url::parse(line).map_err(|_| "invalid trojan share URL".to_string())?;
    if !url.scheme().eq_ignore_ascii_case("trojan") {
        return Err("invalid trojan share URL scheme".to_string());
    }
    let raw_password =
        raw_authority_userinfo(line).ok_or("trojan share link is missing a password")?;
    let password = percent_decode_str(raw_password)
        .decode_utf8()
        .map_err(|_| "trojan password is not valid UTF-8".to_string())?;
    if password.is_empty() {
        return Err("trojan share link is missing a password".to_string());
    }
    let server = clean_server_host(url.host_str().ok_or("trojan link missing host")?)?;
    let port = url.port().unwrap_or(443);
    if port == 0 {
        return Err("trojan port must not be 0".to_string());
    }
    const TROJAN_QUERY_KEYS: &[&str] = &[
        "type",
        "sni",
        "peer",
        "allowinsecure",
        "insecure",
        "path",
        "host",
        "security",
    ];
    let params = query_pairs_lower(&url)?;
    check_allowed_query_params(&params, "trojan", TROJAN_QUERY_KEYS)?;

    let transport = params.get("type").map(String::as_str).unwrap_or("tcp");
    let mut ws_opts = None;
    match transport.trim() {
        "" | "tcp" => {
            for key in ["path", "host"] {
                if has_nonempty_param(&params, key) {
                    return Err(unsupported_kind("trojan tcp", "parameter", key));
                }
            }
        }
        "ws" => {
            ws_opts = Some(build_ws_opts(
                params.get("path").map(String::as_str),
                params.get("host").map(String::as_str),
            ));
        }
        other => return Err(unsupported_kind("trojan", "transport", other)),
    }

    if let Some(security) = params.get("security").map(|s| s.trim())
        && !security.is_empty()
        && security != "tls"
    {
        return Err(unsupported_kind("trojan", "security mode", security));
    }
    let sni = resolved_sni_param(&params)?;

    let fallback = format!("{server}:{port}");
    let name = url.fragment().map(str::to_string);
    let mut map = Mapping::new();
    insert_str(&mut map, "name", fragment_name(name.as_deref(), &fallback));
    insert_str(&mut map, "type", "trojan");
    insert_str(&mut map, "password", password.into_owned());
    insert_str(&mut map, "server", server);
    insert_u64(&mut map, "port", u64::from(port));

    if let Some(sni) = sni {
        insert_str(&mut map, "sni", sni);
    }
    apply_skip_cert_verify(&params, &mut map)?;
    if let Some(ws) = ws_opts {
        insert_str(&mut map, "network", "ws");
        insert_mapping(&mut map, "ws-opts", ws);
    }
    Ok(map)
}
