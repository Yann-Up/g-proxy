//! Bounded, deduplicated LAN IPv4 discovery without external network probes.
//!
//! Address selection policy:
//! - only IPv4 unicast addresses from adapters reported UP (Windows backend skips software
//!   loopback interfaces);
//! - excludes loopback (`127.0.0.0/8`), link-local (`169.254.0.0/16`), unspecified (`0.0.0.0`),
//!   multicast, and limited broadcast (`255.255.255.255`);
//! - deduplicated, RFC 1918 private ranges (`10/8`, `172.16/12`, `192.168/16`) listed first and
//!   then ascending numeric address order, capped at [`MAX_LAN_IPV4_ADDRESSES`] entries.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::Arc;

use anyhow::Result;

pub const MAX_LAN_IPV4_ADDRESSES: usize = 8;

pub trait LanIpv4Discovery: Send + Sync {
    /// Enumerates raw IPv4 candidates from local interfaces; filtering and bounding happen in
    /// [`discover_lan_ipv4`].
    fn enumerate_ipv4_candidates(&self) -> Result<Vec<Ipv4Addr>>;
}

pub fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
    !(ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast())
}

fn is_rfc1918_private(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

pub fn select_lan_ipv4_addresses(candidates: impl IntoIterator<Item = Ipv4Addr>) -> Vec<Ipv4Addr> {
    let mut unique: Vec<Ipv4Addr> = candidates
        .into_iter()
        .filter(|ip| is_usable_lan_ipv4(*ip))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    unique.sort_by_key(|ip| (!is_rfc1918_private(*ip), *ip));
    unique.truncate(MAX_LAN_IPV4_ADDRESSES);
    unique
}

pub fn discover_lan_ipv4(discovery: &dyn LanIpv4Discovery) -> Result<Vec<Ipv4Addr>> {
    let raw = discovery.enumerate_ipv4_candidates()?;
    Ok(select_lan_ipv4_addresses(raw))
}

#[derive(Debug, Default)]
pub struct SystemLanIpv4Discovery;

impl LanIpv4Discovery for SystemLanIpv4Discovery {
    fn enumerate_ipv4_candidates(&self) -> Result<Vec<Ipv4Addr>> {
        enumerate_system_ipv4_candidates()
    }
}

pub fn default_lan_ipv4_discovery() -> Arc<dyn LanIpv4Discovery> {
    Arc::new(SystemLanIpv4Discovery)
}

#[cfg(windows)]
fn enumerate_system_ipv4_candidates() -> Result<Vec<Ipv4Addr>> {
    windows_impl::enumerate_ipv4_candidates()
}

#[cfg(not(windows))]
fn enumerate_system_ipv4_candidates() -> Result<Vec<Ipv4Addr>> {
    Ok(Vec::new())
}

#[cfg(windows)]
mod windows_impl {
    use std::net::Ipv4Addr;
    use std::ptr;

    use anyhow::{Result, bail};
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::IF_TYPE_SOFTWARE_LOOPBACK;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    const INITIAL_BUFFER_BYTES: usize = 16 * 1024;
    const MAX_BUFFER_BYTES: usize = 4 * 1024 * 1024;
    const MAX_BUFFER_RETRIES: usize = 4;
    const MAX_ADAPTERS: usize = 256;
    const MAX_UNICAST_PER_ADAPTER: usize = 128;

    pub(super) fn enumerate_ipv4_candidates() -> Result<Vec<Ipv4Addr>> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size = INITIAL_BUFFER_BYTES as u32;
        // SAFETY: size query passes a null adapter list pointer, which GetAdaptersAddresses supports
        // to return the required buffer size in `size` without dereferencing the null pointer.
        let initial = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_INET),
                flags,
                ptr::null(),
                ptr::null_mut(),
                &mut size,
            )
        };
        if initial == ERROR_SUCCESS {
            if size == 0 {
                return Ok(Vec::new());
            }
        } else if initial != ERROR_BUFFER_OVERFLOW {
            bail!("GetAdaptersAddresses size query failed (code {initial})");
        }
        let mut buf_len = (size as usize).max(INITIAL_BUFFER_BYTES);

        for _ in 0..MAX_BUFFER_RETRIES {
            if buf_len == 0 || buf_len > MAX_BUFFER_BYTES {
                bail!("GetAdaptersAddresses requested out-of-bounds buffer size {buf_len}");
            }
            let word_bytes = std::mem::size_of::<usize>();
            let word_count = buf_len.div_ceil(word_bytes);
            let mut buffer = vec![0usize; word_count];
            let mut in_out_size = (word_count * word_bytes) as u32;
            // SAFETY: buffer is a non-null Vec<usize> allocation of in_out_size bytes, aligned to
            // usize (8 bytes on x86_64, matching IP_ADAPTER_ADDRESSES_LH alignment), alive for the
            // call, and in_out_size accurately reports its capacity in bytes.
            let code = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_INET),
                    flags,
                    ptr::null(),
                    buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut in_out_size,
                )
            };
            if code == ERROR_SUCCESS {
                // SAFETY: GetAdaptersAddresses returned ERROR_SUCCESS; the linked structures it
                // populated reside inside `buffer` up to in_out_size bytes (bounded by allocation).
                return Ok(unsafe { walk_ipv4_addresses(&buffer, in_out_size as usize) });
            }
            if code != ERROR_BUFFER_OVERFLOW {
                bail!("GetAdaptersAddresses enumeration failed (code {code})");
            }
            buf_len = (in_out_size as usize).max(buf_len.saturating_mul(2));
        }
        bail!("GetAdaptersAddresses buffer size did not converge within retry limit")
    }

    // SAFETY: caller guarantees `buffer` holds a complete GetAdaptersAddresses result buffer and
    // `valid_len` does not exceed the backing allocation size; traversal bounds-checks every node
    // pointer and string/address pointer before reading, with strict iteration caps.
    unsafe fn walk_ipv4_addresses(buffer: &[usize], valid_len: usize) -> Vec<Ipv4Addr> {
        let buf_start = buffer.as_ptr() as usize;
        let buf_end = buf_start + valid_len.min(std::mem::size_of_val(buffer));
        let mut out = Vec::new();

        let mut adapter = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        for _ in 0..MAX_ADAPTERS {
            let addr = adapter as usize;
            if addr == 0
                || addr < buf_start
                || addr > buf_end.saturating_sub(size_of::<IP_ADAPTER_ADDRESSES_LH>())
            {
                break;
            }
            // SAFETY: addr validated inside [buf_start, buf_end] with full struct extent and aligned
            // to 8 bytes (original adapter list base and Next links are pointer-aligned).
            let adapter_ref = unsafe { &*adapter };
            let up = adapter_ref.OperStatus == IfOperStatusUp;
            let not_loopback_if = adapter_ref.IfType != IF_TYPE_SOFTWARE_LOOPBACK;
            if up && not_loopback_if {
                let mut unicast = adapter_ref.FirstUnicastAddress;
                for _ in 0..MAX_UNICAST_PER_ADAPTER {
                    let uaddr = unicast as usize;
                    if uaddr == 0
                        || uaddr < buf_start
                        || uaddr > buf_end.saturating_sub(size_of::<windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_UNICAST_ADDRESS_LH>())
                    {
                        break;
                    }
                    // SAFETY: uaddr validated inside buffer bounds with full unicast struct extent
                    // and pointer alignment (linked list node allocated by iphlpapi).
                    let uref = unsafe { &*unicast };
                    let sa = uref.Address.lpSockaddr as *const SOCKADDR_IN;
                    let sa_addr = sa as usize;
                    if !sa.is_null()
                        && (uref.Address.iSockaddrLength as usize) >= size_of::<SOCKADDR_IN>()
                        && sa_addr >= buf_start
                        && sa_addr <= buf_end.saturating_sub(size_of::<SOCKADDR_IN>())
                    {
                        // SAFETY: sa validated non-null and fully inside buffer bounds; SOCKADDR
                        // storage is 4-byte aligned, and read_unaligned is safe even if not.
                        let sock = unsafe { ptr::read_unaligned(sa) };
                        if u32::from(sock.sin_family) == u32::from(AF_INET) {
                            // SAFETY: union S_addr field is a u32 in network byte order (plain old
                            // data); to_ne_bytes recovers exact memory octets on this target.
                            let octets = unsafe { sock.sin_addr.S_un.S_addr.to_ne_bytes() };
                            out.push(Ipv4Addr::from(octets));
                        }
                    }
                    unicast = uref.Next;
                }
            }
            adapter = adapter_ref.Next;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct FakeDiscovery {
        result: Mutex<std::result::Result<Vec<Ipv4Addr>, String>>,
    }

    impl LanIpv4Discovery for FakeDiscovery {
        fn enumerate_ipv4_candidates(&self) -> Result<Vec<Ipv4Addr>> {
            match &*self.result.lock().unwrap() {
                Ok(list) => Ok(list.clone()),
                Err(msg) => Err(anyhow::anyhow!(msg.clone())),
            }
        }
    }

    #[test]
    fn filters_loopback_linklocal_unspecified_multicast_and_broadcast() {
        let picked = select_lan_ipv4_addresses([
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(127, 1, 2, 3),
            Ipv4Addr::new(169, 254, 10, 20),
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(255, 255, 255, 255),
            Ipv4Addr::new(192, 168, 31, 10),
        ]);
        assert_eq!(picked, vec![Ipv4Addr::new(192, 168, 31, 10)]);
    }

    #[test]
    fn deduplicates_sorts_private_first_and_caps_count() {
        let raw = vec![
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(172, 16, 0, 9),
            Ipv4Addr::new(192, 168, 5, 2),
            Ipv4Addr::new(192, 168, 5, 2),
            Ipv4Addr::new(10, 0, 0, 7),
            Ipv4Addr::new(100, 64, 0, 3),
            Ipv4Addr::new(172, 32, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(192, 168, 1, 2),
            Ipv4Addr::new(192, 168, 1, 3),
        ];
        let picked = select_lan_ipv4_addresses(raw);
        assert_eq!(picked.len(), MAX_LAN_IPV4_ADDRESSES);
        assert_eq!(
            picked[..5],
            [
                Ipv4Addr::new(10, 0, 0, 7),
                Ipv4Addr::new(172, 16, 0, 9),
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(192, 168, 1, 2),
                Ipv4Addr::new(192, 168, 1, 3),
            ]
        );
        assert_eq!(
            &picked[6..],
            &[Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(100, 64, 0, 3)]
        );
        assert!(!picked.contains(&Ipv4Addr::new(172, 32, 0, 1)));
    }

    #[test]
    fn discovery_wraps_backend_errors_and_empty_states() {
        let failing = FakeDiscovery {
            result: Mutex::new(Err("simulated adapter failure".into())),
        };
        let err = discover_lan_ipv4(&failing).unwrap_err();
        assert!(err.to_string().contains("simulated adapter failure"));

        let empty = FakeDiscovery {
            result: Mutex::new(Ok(vec![Ipv4Addr::LOCALHOST])),
        };
        assert!(discover_lan_ipv4(&empty).unwrap().is_empty());
    }
}
