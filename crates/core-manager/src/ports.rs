use std::collections::HashSet;
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::time::{Duration, Instant};

use thiserror::Error;

pub const MIN_CANDIDATE_PORT: u16 = 1024;
pub const MAX_CANDIDATE_PORT: u16 = 65535;
pub const MAX_PORT_ATTEMPTS_LIMIT: usize = 20;
pub const MAX_PORT_SCAN_STEPS: usize = 512;
pub const MAX_EPHEMERAL_PROBES: usize = 32;
pub const PORT_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PortError {
    #[error("no available TCP/UDP port within bounded scan (preferred={preferred})")]
    NoAvailablePort { preferred: u16 },
}

pub fn is_port_bindable(port: u16) -> bool {
    if port < MIN_CANDIDATE_PORT {
        return false;
    }
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
        && UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
}

fn probe_ephemeral(forbidden: u16, excluded: &HashSet<u16>) -> Option<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
    let port = listener.local_addr().ok()?.port();
    if port < MIN_CANDIDATE_PORT || port == forbidden || excluded.contains(&port) {
        return None;
    }
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).ok()?;
    drop(udp);
    drop(listener);
    Some(port)
}

pub fn next_free_port(
    preferred: u16,
    forbidden: u16,
    excluded: &HashSet<u16>,
) -> Result<u16, PortError> {
    let start = u32::from(preferred.clamp(MIN_CANDIDATE_PORT, MAX_CANDIDATE_PORT));
    let range = u32::from(MAX_CANDIDATE_PORT) - u32::from(MIN_CANDIDATE_PORT) + 1;
    let deadline = Instant::now() + PORT_PROBE_TIMEOUT;

    for step in 0..MAX_PORT_SCAN_STEPS as u32 {
        if Instant::now() >= deadline {
            break;
        }
        let offset = (start - u32::from(MIN_CANDIDATE_PORT) + step) % range;
        let candidate = (u32::from(MIN_CANDIDATE_PORT) + offset) as u16;
        if candidate == forbidden || excluded.contains(&candidate) {
            continue;
        }
        if is_port_bindable(candidate) {
            return Ok(candidate);
        }
    }

    for _ in 0..MAX_EPHEMERAL_PROBES {
        if Instant::now() >= deadline {
            break;
        }
        if let Some(port) = probe_ephemeral(forbidden, excluded) {
            return Ok(port);
        }
    }

    Err(PortError::NoAvailablePort { preferred })
}

pub fn select_port_pair(
    requested_mixed: u16,
    requested_ctrl: u16,
    excluded: &HashSet<u16>,
) -> Result<(u16, u16), PortError> {
    let mixed = if requested_mixed >= MIN_CANDIDATE_PORT
        && requested_mixed != requested_ctrl
        && !excluded.contains(&requested_mixed)
        && is_port_bindable(requested_mixed)
    {
        requested_mixed
    } else {
        next_free_port(
            requested_mixed.max(MIN_CANDIDATE_PORT),
            requested_ctrl,
            excluded,
        )?
    };
    let ctrl = if requested_ctrl >= MIN_CANDIDATE_PORT
        && requested_ctrl != mixed
        && !excluded.contains(&requested_ctrl)
        && is_port_bindable(requested_ctrl)
    {
        requested_ctrl
    } else {
        next_free_port(requested_ctrl.max(MIN_CANDIDATE_PORT), mixed, excluded)?
    };
    Ok((mixed, ctrl))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn avoids_occupied_ports_and_returns_distinct_pair() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let occupied = listener.local_addr().unwrap().port();
        assert!(occupied >= 1024);
        assert!(!is_port_bindable(occupied));

        let excluded = HashSet::new();
        let (mixed, ctrl) = select_port_pair(occupied, occupied, &excluded).unwrap();
        assert_ne!(mixed, ctrl);
        assert_ne!(mixed, occupied);
        assert_ne!(ctrl, occupied);
        assert!(is_port_bindable(mixed));
        assert!(is_port_bindable(ctrl));
    }

    #[test]
    fn udp_occupied_port_is_rejected() {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let occupied_udp = udp.local_addr().unwrap().port();
        if occupied_udp < MIN_CANDIDATE_PORT {
            return;
        }
        assert!(
            !is_port_bindable(occupied_udp),
            "port with bound UDP socket must not be considered free"
        );
        let port = next_free_port(occupied_udp, 0, &HashSet::new()).unwrap();
        assert_ne!(port, occupied_udp);
    }

    #[test]
    fn next_free_port_exhaustion_returns_err_promptly() {
        let excluded: HashSet<u16> = (MIN_CANDIDATE_PORT..=MAX_CANDIDATE_PORT).collect();
        let start = Instant::now();
        let err = next_free_port(17890, 0, &excluded).unwrap_err();
        assert_eq!(err, PortError::NoAvailablePort { preferred: 17890 });
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(select_port_pair(17890, 19090, &excluded).is_err());
    }

    #[test]
    fn forbidden_and_excluded_ports_are_skipped() {
        let preferred_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let preferred = preferred_listener.local_addr().unwrap().port().max(1024);
        drop(preferred_listener);
        let excluded = HashSet::from([preferred]);
        let port = next_free_port(preferred, preferred.wrapping_add(1), &excluded).unwrap();
        assert_ne!(port, preferred);
        assert!(!excluded.contains(&port));
    }
}
