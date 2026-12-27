//! Shared validation and default Fake-IP filter baseline for persisted TUN/DNS settings.
//!
//! Wildcard semantics follow mihomo v1.19.35 `component/trie/domain.go` (`ValidAndSplitDomain` and
//! `DomainSetBuilder::Insert`): a leading `+.` label matches the root domain itself plus any-depth
//! subdomains, while `*.` matches a whole single label. Prefix-only `+.`/`*.` patterns without at
//! least two literal labels are rejected so custom exceptions cannot silently bypass fake-ip for an
//! entire public suffix. Validation errors are static strings and never echo user input.

use std::net::IpAddr;

use url::{Host, Url};

pub const DEFAULT_DNS_ENHANCED_MODE: &str = "fake-ip";
pub const MAX_FAKE_IP_FILTER_APPEND: usize = 128;
pub const MAX_UPSTREAM_DNS: usize = 32;
pub const MAX_FAKE_IP_FILTER_ENTRY_BYTES: usize = 253;
pub const MAX_UPSTREAM_DNS_ENTRY_BYTES: usize = 512;
pub const MAX_COMPOSED_FAKE_IP_FILTER: usize = 1024;

/// Conservative Windows daily-use Fake-IP exclusion baseline (blacklist mode).
///
/// Categories and rationale:
/// - `+.lan`, `+.local`, `localhost`: LAN suffix and mDNS names resolve to real LAN/loopback addresses
///   so local discovery, printers, NAS and Windows name resolution never receive 198.18.x.x; `+.` also
///   covers the bare suffix label (superset of legacy `*.lan`/`*.local`).
/// - `time.windows.com`, `pool.ntp.org`, `+.pool.ntp.org`: Windows time sync and NTP pool root plus
///   numbered pool hosts (`0.pool.ntp.org` etc.); NTP clients require real IPs for UDP 123.
/// - `dns.msftncsi.com`, `www.msftncsi.com`, `www.msftconnecttest.com`: Windows NCSI probes; identical to
///   mihomo v1.19.35's built-in `FakeIPFilter` defaults so Windows does not report "No Internet".
/// - `localhost.ptlogin2.qq.com`: existing QQ local PTLogin callback default, preserved unchanged.
/// - `stun.l.google.com`, `stun.cloudflare.com`, `stun.qq.com`: well-established public/Tencent STUN
///   server hostnames (exact hosts only, never `+.google.com` or `+.qq.com` whole-vendor suffixes).
/// - `+.stun.playstation.net`: PlayStation Network STUN-only subdomain suffix (PSN voice/NAT checks).
/// - `+.srv.nintendo.net`: Nintendo Switch NAT traversal / network service subdomain suffix used by
///   console P2P connectivity checks (narrower than `nintendo.net`).
/// - `+.discord.media`: Discord dedicated voice/media transport domain (voice UDP connectivity).
pub const DEFAULT_FAKE_IP_FILTER: [&str; 16] = [
    "+.lan",
    "+.local",
    "localhost",
    "time.windows.com",
    "pool.ntp.org",
    "+.pool.ntp.org",
    "dns.msftncsi.com",
    "www.msftncsi.com",
    "www.msftconnecttest.com",
    "localhost.ptlogin2.qq.com",
    "stun.l.google.com",
    "stun.cloudflare.com",
    "stun.qq.com",
    "+.stun.playstation.net",
    "+.srv.nintendo.net",
    "+.discord.media",
];

const PUBLIC_SUFFIX_GUARDS: [&str; 17] = [
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.cn", "net.cn", "org.cn", "gov.cn", "co.jp", "ne.jp",
    "or.jp", "com.au", "net.au", "org.au", "co.nz", "co.in", "co.kr",
];

pub fn default_dns_enhanced_mode() -> String {
    DEFAULT_DNS_ENHANCED_MODE.to_string()
}

pub fn is_false(value: &bool) -> bool {
    !*value
}

pub fn is_default_enhanced_mode(mode: &str) -> bool {
    mode == DEFAULT_DNS_ENHANCED_MODE
}

pub fn validate_dns_enhanced_mode(mode: &str) -> Result<(), &'static str> {
    match mode {
        "fake-ip" | "redir-host" => Ok(()),
        _ => Err("dns_enhanced_mode must be fake-ip or redir-host"),
    }
}

fn is_valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

fn is_public_suffix(literal_labels: &[&str]) -> bool {
    let joined = literal_labels.join(".").to_ascii_lowercase();
    PUBLIC_SUFFIX_GUARDS.contains(&joined.as_str())
}

pub fn validate_fake_ip_filter_entry(entry: &str) -> Result<(), &'static str> {
    if entry.is_empty() || entry.len() > MAX_FAKE_IP_FILTER_ENTRY_BYTES {
        return Err("fake-ip-filter entry length must be in 1..=253 bytes");
    }
    if !entry.is_ascii()
        || entry
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("fake-ip-filter entry must be ASCII without whitespace or control characters");
    }
    if entry
        .bytes()
        .any(|b| matches!(b, b':' | b'/' | b'\\' | b'?' | b'#' | b'@'))
    {
        return Err(
            "fake-ip-filter entry must not contain scheme, port, path or fragment delimiters",
        );
    }
    if entry.starts_with('.') || entry.ends_with('.') || entry.contains("..") {
        return Err("fake-ip-filter domain labels must not be empty");
    }
    let labels: Vec<&str> = entry.split('.').collect();
    for (i, label) in labels.iter().enumerate() {
        if label.contains('+') {
            if *label != "+" || i != 0 {
                return Err("fake-ip-filter '+' wildcard is only allowed as the leading label");
            }
        } else if label.contains('*') && *label != "*" {
            return Err("fake-ip-filter '*' wildcard must occupy a whole label");
        } else if !label.contains('*') && !is_valid_label(label) {
            return Err("fake-ip-filter labels must be 1..=63 ASCII letters, digits or hyphens");
        }
    }
    if labels
        .last()
        .is_some_and(|last| *last == "+" || *last == "*")
    {
        return Err("fake-ip-filter pattern must end with a domain label");
    }

    let literal_labels: Vec<&str> = labels
        .iter()
        .copied()
        .filter(|l| *l != "+" && *l != "*")
        .collect();
    let has_wildcard = literal_labels.len() != labels.len();
    let local_tld_exception = literal_labels.len() == 1
        && matches!(
            literal_labels[0].to_ascii_lowercase().as_str(),
            "lan" | "local"
        );

    if has_wildcard {
        if !local_tld_exception {
            if literal_labels.len() < 2 {
                return Err(
                    "wildcard fake-ip-filter entries require at least two domain labels (except .lan/.local)",
                );
            }
            if is_public_suffix(&literal_labels) {
                return Err("wildcard fake-ip-filter entry targets a public suffix");
            }
        }
    } else if literal_labels.len() < 2 {
        if !entry.eq_ignore_ascii_case("localhost") {
            return Err("fake-ip-filter domain must have at least two labels (or localhost)");
        }
    } else if is_public_suffix(&literal_labels) {
        return Err("fake-ip-filter entry targets a public suffix");
    }

    if !local_tld_exception
        && literal_labels
            .last()
            .is_some_and(|last| !last.bytes().any(|b| b.is_ascii_alphabetic()))
    {
        return Err("fake-ip-filter domain must end with an alphabetic TLD label");
    }
    Ok(())
}

pub fn validate_fake_ip_filter_append(list: &[String]) -> Result<(), &'static str> {
    if list.len() > MAX_FAKE_IP_FILTER_APPEND {
        return Err("custom fake-ip-filter list exceeds the 128 entry limit");
    }
    for entry in list {
        validate_fake_ip_filter_entry(entry)?;
    }
    Ok(())
}

pub fn validate_upstream_dns_entry(entry: &str) -> Result<(), &'static str> {
    if entry.is_empty() || entry.len() > MAX_UPSTREAM_DNS_ENTRY_BYTES {
        return Err("upstream DNS entry length must be in 1..=512 bytes");
    }
    if !entry.is_ascii()
        || entry
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || entry.contains('\\')
    {
        return Err("upstream DNS entry must be ASCII without whitespace or backslashes");
    }
    if matches!(entry, "system" | "system://" | "dhcp://system") {
        return Ok(());
    }
    if entry.parse::<IpAddr>().is_ok() {
        return Ok(());
    }

    let uri = if entry.contains("://") {
        entry.to_string()
    } else {
        format!("udp://{entry}")
    };
    let url =
        Url::parse(&uri).map_err(|_| "upstream DNS is not a valid server URI or host:port")?;
    if !matches!(
        url.scheme(),
        "udp" | "tcp" | "tls" | "http" | "https" | "quic"
    ) {
        return Err("upstream DNS scheme must be udp, tcp, tls, http, https, quic or system");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("upstream DNS must not contain credentials");
    }
    if url.fragment().is_some() {
        return Err("upstream DNS must not contain a fragment");
    }
    if url.query().is_some() {
        return Err("upstream DNS must not contain query parameters");
    }
    let Some(host) = url.host() else {
        return Err("upstream DNS must include a host");
    };
    if let Host::Domain(domain) = host {
        if domain.is_empty()
            || domain.len() > MAX_FAKE_IP_FILTER_ENTRY_BYTES
            || domain.starts_with('.')
            || domain.ends_with('.')
            || domain.contains("..")
        {
            return Err("upstream DNS domain host is invalid");
        }
        for label in domain.split('.') {
            if !is_valid_label(label) {
                return Err("upstream DNS domain labels must be 1..=63 letters, digits or hyphens");
            }
        }
    }
    if url.port() == Some(0) {
        return Err("upstream DNS port must be in 1..=65535");
    }
    if !matches!(url.scheme(), "http" | "https") && !url.path().is_empty() && url.path() != "/" {
        return Err("upstream DNS path is only supported for http/https DoH URLs");
    }
    Ok(())
}

pub fn validate_upstream_dns_list(list: &[String]) -> Result<(), &'static str> {
    if list.len() > MAX_UPSTREAM_DNS {
        return Err("upstream DNS list exceeds the 32 entry limit");
    }
    for entry in list {
        validate_upstream_dns_entry(entry)?;
    }
    Ok(())
}

pub fn validate_tun_dns_fields(
    enhanced_mode: &str,
    custom_fake_ip_filter: &[String],
    upstream_dns: &[String],
) -> Result<(), &'static str> {
    validate_dns_enhanced_mode(enhanced_mode)?;
    validate_fake_ip_filter_append(custom_fake_ip_filter)?;
    validate_upstream_dns_list(upstream_dns)?;
    Ok(())
}
