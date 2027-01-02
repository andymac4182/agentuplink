//! Loopback listener reservations for process fixtures.

use std::{net::SocketAddr, ops::RangeInclusive};

use uuid::Uuid;

// Child processes bind after exec. A port from bind(0) can become the source of
// an outgoing Redis or readiness connection during that handoff. Keep the
// listener reservations, but also exclude the kernel's automatic port pool.
pub(crate) fn automatic_ports() -> Result<RangeInclusive<u16>, &'static str> {
    #[cfg(target_os = "linux")]
    {
        let bounds = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
            .map_err(|_| "read Linux automatic port range")?;
        let mut ports = bounds.split_whitespace().map(str::parse::<u16>);
        match (ports.next(), ports.next(), ports.next()) {
            (Some(Ok(first)), Some(Ok(last)), None) if first <= last => Ok(first..=last),
            _ => Err("invalid Linux automatic port range"),
        }
    }
    #[cfg(target_os = "macos")]
    {
        Ok(49152..=65535)
    }
}

pub(crate) fn listener_candidates(
    start: u16,
    automatic: RangeInclusive<u16>,
) -> impl Iterator<Item = u16> {
    (0..16384)
        .map(move |offset| 16384 + start.wrapping_add(offset) % 16384)
        .filter(move |port| !automatic.contains(port))
        .take(256)
}

pub(crate) fn reserve_listener<T>(
    bind: impl Fn(SocketAddr) -> std::io::Result<T>,
) -> Result<(SocketAddr, T), &'static str> {
    // Try occupied alternatives only before publishing the new address.
    let start = Uuid::new_v4().as_fields().1;
    for port in listener_candidates(start, automatic_ports()?) {
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        match bind(address) {
            Ok(socket) => return Ok((address, socket)),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(_) => return Err("bind fixture listener"),
        }
    }
    Err("no available fixture listener outside automatic port range")
}
