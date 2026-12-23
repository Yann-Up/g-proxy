use std::collections::HashSet;
use std::net::{Ipv4Addr, TcpListener};

pub const MIN_CANDIDATE_PORT: u16 = 1024;
pub const MAX_CANDIDATE_PORT: u16 = 65535;
pub const MAX_PORT_ATTEMPTS_LIMIT: usize = 20;

/// Pre-spawn probe only; the kernel's actual bind + API readiness decides success (design §6.2).
pub fn is_port_bindable(port: u16) -> bool {
    if port < MIN_CANDIDATE_PORT {
        return false;
    }
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
}

pub fn next_free_port(preferred: u16, forbidden: u16, excluded: &HashSet<u16>) -> u16 {
    let start = u32::from(preferred.clamp(MIN_CANDIDATE_PORT, MAX_CANDIDATE_PORT));
    for step in 0..65_536u32 {
        let offset = (start - u32::from(MIN_CANDIDATE_PORT) + step)
            % (u32::from(MAX_CANDIDATE_PORT) - u32::from(MIN_CANDIDATE_PORT) + 1);
        let candidate = (u32::from(MIN_CANDIDATE_PORT) + offset) as u16;
        if candidate == forbidden || excluded.contains(&candidate) {
            continue;
        }
        if is_port_bindable(candidate) {
            return candidate;
        }
    }
    // Fallback to OS-assigned ephemeral port probe.
    loop {
        if let Ok(l) = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            && let Ok(addr) = l.local_addr()
        {
            let p = addr.port();
            drop(l);
            if p != forbidden && p >= MIN_CANDIDATE_PORT && !excluded.contains(&p) {
                return p;
            }
        }
    }
}

pub fn select_port_pair(
    requested_mixed: u16,
    requested_ctrl: u16,
    excluded: &HashSet<u16>,
) -> (u16, u16) {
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
        )
    };
    let ctrl = if requested_ctrl >= MIN_CANDIDATE_PORT
        && requested_ctrl != mixed
        && !excluded.contains(&requested_ctrl)
        && is_port_bindable(requested_ctrl)
    {
        requested_ctrl
    } else {
        next_free_port(requested_ctrl.max(MIN_CANDIDATE_PORT), mixed, excluded)
    };
    (mixed, ctrl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avoids_occupied_ports_and_returns_distinct_pair() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let occupied = listener.local_addr().unwrap().port();
        assert!(occupied >= 1024);
        assert!(!is_port_bindable(occupied));

        let excluded = HashSet::new();
        let (mixed, ctrl) = select_port_pair(occupied, occupied, &excluded);
        assert_ne!(mixed, ctrl);
        assert_ne!(mixed, occupied);
        assert_ne!(ctrl, occupied);
        assert!(is_port_bindable(mixed));
        assert!(is_port_bindable(ctrl));
    }
}
