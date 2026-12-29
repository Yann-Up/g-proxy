use std::net::IpAddr;

use serde_norway::{Mapping, Value};
use url::Url;

use super::common::{
    check_allowed_query_params, clean_server_host, fragment_name, insert_bool, insert_str,
    insert_u64, parse_query_bool, percent_decode_credential, query_pairs_lower, validate_root_path,
};

fn parse_ip_entry(raw: &str) -> Result<IpAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("wireguard address entry is empty".to_owned());
    }
    let (ip_part, prefix_opt) = match trimmed.split_once('/') {
        Some((ip, prefix)) => (ip.trim(), Some(prefix.trim())),
        None => (trimmed, None),
    };
    let addr: IpAddr = ip_part
        .parse()
        .map_err(|_| "wireguard address contains an invalid IP".to_owned())?;
    if let Some(prefix_str) = prefix_opt {
        let max_bits = match addr {
            IpAddr::V4(_) => 32u8,
            IpAddr::V6(_) => 128u8,
        };
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|_| "wireguard address CIDR prefix is invalid".to_owned())?;
        if prefix > max_bits {
            return Err("wireguard address CIDR prefix out of range".to_owned());
        }
    }
    Ok(addr)
}

fn parse_reserved(raw: &str) -> Result<Vec<Value>, String> {
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.len() != 3 {
        return Err("wireguard reserved must have exactly 3 comma-separated bytes".to_owned());
    }
    let mut out = Vec::with_capacity(3);
    for p in parts {
        let b: u8 = p
            .parse()
            .map_err(|_| "wireguard reserved entries must be integers in 0..=255".to_owned())?;
        out.push(Value::Number(u64::from(b).into()));
    }
    Ok(out)
}

pub(crate) fn parse_wireguard(line: &str) -> Result<Mapping, String> {
    let url = Url::parse(line).map_err(|_| "invalid wireguard share URL".to_owned())?;
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "wireguard" && scheme != "wg" {
        return Err("invalid wireguard share URL scheme".to_owned());
    }
    validate_root_path(&url, "wireguard")?;
    if url.password().is_some() {
        return Err("wireguard share link must not include a password component".to_owned());
    }
    let private_key = percent_decode_credential(url.username(), "wireguard private key")?;
    if private_key.trim().is_empty() {
        return Err("wireguard link missing private key".to_owned());
    }

    let server = clean_server_host(url.host_str().ok_or("wireguard link missing host")?)?;
    let port = url.port().unwrap_or(51820);
    if port == 0 {
        return Err("wireguard port must not be 0".to_owned());
    }

    const WG_QUERY_KEYS: &[&str] = &[
        "publickey",
        "public-key",
        "address",
        "ip",
        "mtu",
        "reserved",
        "presharedkey",
        "pre-shared-key",
        "psk",
        "udp",
        "remote-dns-resolve",
        "remotednsresolve",
    ];
    let params = query_pairs_lower(&url)?;
    check_allowed_query_params(&params, "wireguard", WG_QUERY_KEYS)?;

    let public_key = params
        .get("publickey")
        .or_else(|| params.get("public-key"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "wireguard link missing publickey".to_owned())?
        .to_owned();

    let raw_address = params
        .get("address")
        .or_else(|| params.get("ip"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "wireguard link missing address".to_owned())?;

    let mut ipv4: Option<String> = None;
    let mut ipv6: Option<String> = None;
    for entry in raw_address.split(',') {
        match parse_ip_entry(entry)? {
            IpAddr::V4(v4) => {
                if ipv4.is_none() {
                    ipv4 = Some(v4.to_string());
                }
            }
            IpAddr::V6(v6) => {
                if ipv6.is_none() {
                    ipv6 = Some(v6.to_string());
                }
            }
        }
    }
    if ipv4.is_none() && ipv6.is_none() {
        return Err("wireguard link address did not yield an IPv4 or IPv6 address".to_owned());
    }

    let mtu = match params.get("mtu") {
        Some(raw) => {
            let val: u16 = raw
                .trim()
                .parse()
                .map_err(|_| "wireguard mtu must be a valid u16".to_owned())?;
            if !(576..=9000).contains(&val) {
                return Err("wireguard mtu must be between 576 and 9000".to_owned());
            }
            Some(u64::from(val))
        }
        None => None,
    };

    let reserved = match params.get("reserved") {
        Some(raw) => Some(parse_reserved(raw)?),
        None => None,
    };

    let preshared_key = params
        .get("presharedkey")
        .or_else(|| params.get("pre-shared-key"))
        .or_else(|| params.get("psk"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let udp = match params.get("udp") {
        Some(raw) => parse_query_bool(raw)?,
        None => true,
    };

    let remote_dns_resolve = match params
        .get("remote-dns-resolve")
        .or_else(|| params.get("remotednsresolve"))
    {
        Some(raw) => Some(parse_query_bool(raw)?),
        None => None,
    };

    let fallback = format!("{server}:{port}");
    let frag = url.fragment().map(str::to_string);
    let mut map = Mapping::new();
    insert_str(&mut map, "name", fragment_name(frag.as_deref(), &fallback));
    insert_str(&mut map, "type", "wireguard");
    insert_str(&mut map, "server", server);
    insert_u64(&mut map, "port", u64::from(port));
    insert_str(&mut map, "private-key", private_key);
    insert_str(&mut map, "public-key", public_key);
    if let Some(v4) = ipv4 {
        insert_str(&mut map, "ip", v4);
    }
    if let Some(v6) = ipv6 {
        insert_str(&mut map, "ipv6", v6);
    }
    if let Some(psk) = preshared_key {
        insert_str(&mut map, "pre-shared-key", psk);
    }
    if let Some(mtu) = mtu {
        insert_u64(&mut map, "mtu", mtu);
    }
    if let Some(reserved) = reserved {
        map.insert(Value::String("reserved".into()), Value::Sequence(reserved));
    }
    if let Some(rdns) = remote_dns_resolve {
        insert_bool(&mut map, "remote-dns-resolve", rdns);
    }
    insert_bool(&mut map, "udp", udp);
    Ok(map)
}
