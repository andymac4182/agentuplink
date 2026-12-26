//! Notice that this host has changed network, by asking its own routing
//! table. Nothing here sends a packet or needs a privilege, and it works the
//! same way on every platform.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    time::Duration,
};
use tokio::time::{Interval, MissedTickBehavior, interval};

/// One question costs a few microseconds.
const CHECK: Duration = Duration::from_secs(1);

fn checks() -> Interval {
    let mut ticks = interval(CHECK);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticks
}

/// The local address this host would reach `remote` from right now.
/// Connecting a UDP socket selects a route and sends nothing.
///
/// # Errors
/// There is no route, as between two networks.
pub fn source(remote: SocketAddr) -> io::Result<IpAddr> {
    let any: IpAddr = if remote.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let socket = UdpSocket::bind((any, 0))?;
    socket.connect(remote)?;
    Ok(socket.local_addr()?.ip())
}

/// Wait until `remote` is reached from another address than `from`, and
/// return it. A time without any route is not a change.
pub async fn changed(remote: SocketAddr, from: IpAddr) -> IpAddr {
    let mut ticks = checks();
    loop {
        ticks.tick().await;
        if let Ok(now) = source(remote)
            && now != from
        {
            return now;
        }
    }
}

/// Wait until this host no longer has the address `local` and can reach
/// `remote` from another one. A TCP connection from `local` is then lost.
///
/// A host that only prefers another address keeps the old one, as with a
/// daily IPv6 privacy address or a cable beside Wi-Fi. That connection may
/// still work, so this keeps waiting.
pub async fn lost(remote: SocketAddr, local: IpAddr) {
    let mut from = local;
    loop {
        from = changed(remote, from).await;
        if !has_address(local) {
            return;
        }
    }
}

fn has_address(local: IpAddr) -> bool {
    !matches!(
        UdpSocket::bind((local, 0)),
        Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const AWAY: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    fn remote() -> SocketAddr {
        (Ipv4Addr::LOCALHOST, 9).into()
    }

    #[tokio::test(start_paused = true)]
    async fn only_another_address_is_a_change() {
        let here = source(remote()).unwrap();
        assert!(here.is_loopback());
        let stay = tokio::time::timeout(CHECK * 10, changed(remote(), here));
        assert!(stay.await.is_err());
        assert_eq!(changed(remote(), AWAY).await, here);
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_is_lost_only_with_its_address() {
        lost(remote(), AWAY).await;
        // Another loopback address that this host has and does not prefer.
        let kept = IpAddr::V6(Ipv6Addr::LOCALHOST);
        if has_address(kept) {
            let stay = tokio::time::timeout(CHECK * 10, lost(remote(), kept));
            assert!(stay.await.is_err());
        }
    }
}
