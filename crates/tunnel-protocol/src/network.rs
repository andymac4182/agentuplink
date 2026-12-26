//! Notice that this host has slept or changed network, by its clock and its
//! own routing table. Nothing here sends a packet or needs a privilege, and it works the
//! same way on every platform.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    time::{Duration, SystemTime},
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
///
/// `None` says that this host is on a network without `remote`'s kind of
/// address, as from a home with IPv6 to a phone without. Only the relay's
/// other address can be reached from there.
pub async fn changed(remote: SocketAddr, from: IpAddr) -> Option<IpAddr> {
    // A network can hand out its two kinds of address a moment apart.
    const PATIENCE: u32 = 3;
    let mut ticks = checks();
    let mut without = 0;
    loop {
        ticks.tick().await;
        match source(remote) {
            Ok(now) if now != from => return Some(now),
            Err(_) if !has_address(from) && other_family(remote) => without += 1,
            _ => without = 0,
        }
        if without == PATIENCE {
            return None;
        }
    }
}

/// Wait until this host no longer has the address `local` and is on some
/// network again. A TCP connection from `local` to `remote` is then lost.
///
/// A host that only prefers another address keeps the old one, as with a
/// daily IPv6 privacy address or a cable beside Wi-Fi. That connection may
/// still work, so this keeps waiting.
pub async fn lost(remote: SocketAddr, local: IpAddr) {
    let mut ticks = checks();
    loop {
        ticks.tick().await;
        if !has_address(local) && (source(remote).is_ok() || other_family(remote)) {
            return;
        }
    }
}

/// Whether there is a route to the internet in the family that `remote` is
/// not of. The addresses are for documentation, and nothing is sent to them.
fn other_family(remote: SocketAddr) -> bool {
    let elsewhere: IpAddr = if remote.is_ipv4() {
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into()
    } else {
        Ipv4Addr::new(192, 0, 2, 1).into()
    };
    source((elsewhere, 9).into()).is_ok()
}

/// Wait until this host, or this process, stood still for longer than
/// `longest`. Everything it was connected to may have given up on it.
pub async fn slept(longest: Duration) {
    slept_by(SystemTime::now, longest).await;
}

/// The wall clock, because the monotonic one can stand still during a sleep.
/// Setting the clock far ahead looks the same and costs one reconnect.
async fn slept_by(mut clock: impl FnMut() -> SystemTime, longest: Duration) {
    let mut ticks = checks();
    let mut last = clock();
    loop {
        ticks.tick().await;
        let now = clock();
        if now
            .duration_since(last)
            .is_ok_and(|between| between > longest)
        {
            return;
        }
        last = now;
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
        assert_eq!(changed(remote(), AWAY).await, Some(here));
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_long_pause_between_two_checks_is_a_sleep() {
        const LONGEST: Duration = Duration::from_secs(30);
        // Seconds between one check and the next. The clock may go back.
        let run = async |steps: &[i64]| {
            let mut at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
            let mut steps = steps.iter();
            let clock = move || {
                let step = steps.next().copied().unwrap_or(1);
                let by = Duration::from_secs(step.unsigned_abs());
                at = if step < 0 { at - by } else { at + by };
                at
            };
            tokio::time::timeout(CHECK * 100, slept_by(clock, LONGEST)).await
        };
        assert!(run(&[0, 1, 1, 30, 1, -500, 1]).await.is_err());
        assert!(run(&[0, 1, 1, 31]).await.is_ok());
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
