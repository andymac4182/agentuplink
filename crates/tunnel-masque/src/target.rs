//! The relay is its own CONNECT-UDP destination. Nothing here binds, resolves
//! or connects a socket. Validated datagrams go straight to the device
//! actors in this process.

use std::sync::atomic::{AtomicU16, Ordering};

const FIRST_PORT: u16 = 49_152;
const PORTS: u16 = u16::MAX - FIRST_PORT + 1;

/// The target port to offer on one connection. It names the association in
/// the CONNECT path and is accepted only on the connection that received it.
/// It grants no access: device mTLS and admission do that.
pub(crate) fn offer_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    port_for_sequence(NEXT.fetch_add(1, Ordering::Relaxed))
}

/// Map a wrapping sequence number to the dynamic port range.
pub(crate) const fn port_for_sequence(sequence: u16) -> u16 {
    FIRST_PORT + sequence % PORTS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offers_stay_in_the_dynamic_range_and_change_between_connections() {
        let ports = (0..=PORTS).map(|_| offer_port()).collect::<Vec<_>>();
        assert!(ports.iter().all(|port| *port >= FIRST_PORT));
        assert!(ports.windows(2).all(|pair| pair[0] != pair[1]));
    }
}
