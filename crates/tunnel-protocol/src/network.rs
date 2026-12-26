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

/// Call `moved` each time `remote` is reached from another address than
/// before. A time without any route is not a change. `probe` is [`source`],
/// but for tests.
///
/// Asks once a second. A move whose `moved` failed is tried again then, and so
/// is a first question that failed: the address in use is not known after it,
/// so the next answer counts as a move.
///
/// Returns when this host is on a network without `remote`'s kind of address,
/// as from a home with IPv6 to a phone without. Only the relay's other address
/// can be reached from there.
pub async fn follow(
    remote: SocketAddr,
    mut probe: impl FnMut(SocketAddr) -> io::Result<IpAddr>,
    mut moved: impl FnMut() -> io::Result<()>,
) {
    // A network can hand out its two kinds of address a moment apart.
    const PATIENCE: u32 = 3;
    let mut ticks = checks();
    ticks.tick().await;
    let mut from = probe(remote).ok();
    let mut without = 0;
    while without < PATIENCE {
        ticks.tick().await;
        match probe(remote) {
            Err(_) if !from.is_some_and(has_address) && other_family(remote) => without += 1,
            Ok(now) if from != Some(now) => {
                without = 0;
                if moved().is_ok() {
                    from = Some(now);
                }
            }
            _ => without = 0,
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

/// The addresses this host would use for the internet, one for each family.
pub type Here = [Option<IpAddr>; 2];

/// Where this host is right now.
#[must_use]
pub fn here() -> Here {
    // For documentation, and nothing is sent to them.
    let anywhere: [IpAddr; 2] = [
        Ipv4Addr::new(192, 0, 2, 1).into(),
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
    ];
    anywhere.map(|there| source((there, 9).into()).ok())
}

/// Wait until this host has got another address than `known`, or has slept.
/// An attempt that failed before may work now.
pub async fn fresh(known: Here) {
    const PAUSE: Duration = Duration::from_secs(5);
    tokio::select! {
        () = fresh_by(here, known) => {}
        () = slept(PAUSE) => {}
    }
}

async fn fresh_by(mut look: impl FnMut() -> Here, mut known: Here) {
    let mut ticks = checks();
    loop {
        ticks.tick().await;
        let now = look();
        if now
            .iter()
            .zip(&known)
            .any(|(now, was)| now.is_some() && now != was)
        {
            return;
        }
        known = now;
    }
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

    /// The seconds at which `follow` reported a move. Each answer of `probe`
    /// is for one second, and the last one stays. `fails` moves fail first.
    async fn moves(answers: &[Option<u8>], mut fails: u32) -> Vec<u64> {
        let began = tokio::time::Instant::now();
        let mut answers = answers.iter().copied();
        let mut last = None;
        let probe = |_| -> io::Result<IpAddr> {
            last = answers.next().unwrap_or(last);
            let end = last.ok_or(io::ErrorKind::NetworkUnreachable)?;
            Ok(Ipv4Addr::new(192, 0, 2, end).into())
        };
        let mut seen = Vec::new();
        let moved = || {
            seen.push(began.elapsed().as_secs());
            if fails > 0 {
                fails -= 1;
                return Err(io::ErrorKind::AddrInUse.into());
            }
            Ok(())
        };
        // Without a route in the other family it never ends by itself.
        let _ = tokio::time::timeout(CHECK * 20, follow(remote(), probe, moved)).await;
        seen
    }

    #[tokio::test(start_paused = true)]
    async fn only_another_address_is_a_move() {
        assert!(moves(&[Some(1)], 0).await.is_empty());
        assert!(moves(&[Some(1), None, Some(1)], 0).await.is_empty());
        assert_eq!(moves(&[Some(1), None, Some(2)], 0).await, [2]);
        // There and back again.
        assert_eq!(
            moves(&[Some(1), Some(2), Some(1), Some(2)], 0).await,
            [1, 2, 3]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_network_that_comes_is_fresh_and_one_that_goes_is_not() {
        let after = async |answers: &[Option<u8>]| {
            let began = tokio::time::Instant::now();
            let mut answers = answers.iter().copied();
            let mut last = None;
            let mut look = || {
                last = answers.next().unwrap_or(last);
                [last.map(|end| Ipv4Addr::new(192, 0, 2, end).into()), None]
            };
            let known = look();
            let fresh = tokio::time::timeout(CHECK * 20, fresh_by(look, known)).await;
            fresh.is_ok().then(|| began.elapsed().as_secs())
        };
        assert_eq!(after(&[Some(1), None]).await, None);
        // It came while the last attempt was still under way.
        assert_eq!(after(&[None, Some(1)]).await, Some(0));
        assert_eq!(after(&[None, None, Some(1)]).await, Some(1));
        assert_eq!(after(&[Some(1), Some(1), Some(1), Some(2)]).await, Some(2));
        // Seen from nothing, the same address is a network again.
        assert_eq!(after(&[Some(1), None, Some(1)]).await, Some(1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_question_that_fails_does_not_end_the_watch() {
        assert_eq!(moves(&[None, Some(1), Some(1), Some(2)], 0).await, [1, 3]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_move_that_fails_is_tried_again_each_second() {
        assert_eq!(moves(&[Some(1), Some(2)], 3).await, [1, 2, 3, 4]);
        // Back before it worked: nothing has moved.
        assert_eq!(moves(&[Some(1), Some(2), Some(1)], 3).await, [1]);
    }

    #[tokio::test(start_paused = true)]
    async fn the_real_question_finds_no_move_on_a_host_that_stays() {
        assert!(source(remote()).unwrap().is_loopback());
        let stay = follow(remote(), source, || panic!("this host stays"));
        assert!(tokio::time::timeout(CHECK * 10, stay).await.is_err());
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
