use super::*;

pub(super) type PinnedAddrs = Arc<Mutex<HashMap<String, Vec<SocketAddr>>>>;

pub(super) type LookupFuture =
    Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>;

pub(super) type TargetLookup = Arc<dyn Fn(String, u16) -> LookupFuture + Send + Sync>;

pub(super) struct PinnedResolver {
    pub(super) addrs: PinnedAddrs,
}

impl reqwest::dns::Resolve for PinnedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let key = normalize_domain(name.as_str());
        let found = self
            .addrs
            .lock()
            .ok()
            .and_then(|map| map.get(&key).cloned());
        Box::pin(async move {
            match found.filter(|v| !v.is_empty()) {
                Some(addrs) => {
                    let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
                    Ok(iter)
                }
                None => {
                    let err: Box<dyn std::error::Error + Send + Sync> =
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            "subscription target has no pinned validated addresses",
                        ));
                    Err(err)
                }
            }
        })
    }
}

pub(super) fn is_followed_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

pub(super) fn normalize_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

pub(super) fn blocked_literal_reason(url: &Url) -> Option<&'static str> {
    match url.host() {
        Some(Host::Ipv4(ip)) if is_blocked_ipv4(ip) => Some("blocked IPv4 target"),
        Some(Host::Ipv6(ip)) if is_blocked_ipv6(ip) => Some("blocked IPv6 target"),
        _ => None,
    }
}

pub fn is_blocked_domain_name(domain: &str) -> bool {
    let key = normalize_domain(domain);
    key == "localhost"
        || key.ends_with(".localhost")
        || key.ends_with(".local")
        || key == "metadata.google.internal"
}

pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

pub(super) fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || octets[0] == 0
        || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
}

pub fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    if let Some(v4) = ip.to_ipv4() {
        return is_blocked_ipv4(v4);
    }
    let seg = ip.segments();
    (seg[0] & 0xfe00) == 0xfc00
        || (seg[0] & 0xffc0) == 0xfe80
        || (seg[0] & 0xffc0) == 0xfec0
        || (seg[0] == 0x0064
            && seg[1] == 0xff9b
            && seg[2] == 0
            && seg[3] == 0
            && seg[4] == 0
            && seg[5] == 0)
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001)
        || seg[0] == 0x2002
        || (seg[0] == 0x2001 && seg[1] == 0x0000)
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
}

pub(super) fn validate_url_syntax(url: &Url, initial: bool) -> Result<(), DownloadError> {
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        if initial {
            return Err(DownloadError::UnsupportedScheme {
                scheme: scheme.to_string(),
            });
        }
        return Err(DownloadError::Redirect {
            reason: format!("redirect target scheme '{scheme}' is not http or https"),
        });
    }
    if url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
    {
        if initial {
            return Err(DownloadError::InvalidUrl);
        }
        return Err(DownloadError::Redirect {
            reason: "redirect target has invalid host or embedded credentials".to_string(),
        });
    }
    Ok(())
}
