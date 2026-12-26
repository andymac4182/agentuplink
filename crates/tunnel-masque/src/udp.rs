//! The HTTP/3 socket. One UDP socket carries every association on it, and
//! the kernel drops what does not fit while its reader is busy.

use aws_lc_rs::hmac;
use quinn_proto::{ConnectionId, ConnectionIdGenerator, HashedConnectionIdGenerator, InvalidCid};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{
    fmt, io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Room for about a third of a second at 100 Mbit/s. The kernel caps this at
/// its own ceiling, `net.core.rmem_max` on Linux.
const BUFFER: usize = 4 * 1024 * 1024;

/// Ask for a larger buffer in each direction. A smaller one still works, so a
/// refusal is not an error. macOS refuses a request above its ceiling and
/// Linux reduces it, so step down until one is accepted.
fn grow(socket: &std::net::UdpSocket) {
    let socket = SockRef::from(socket);
    let sizes = || std::iter::successors(Some(BUFFER), |n| (*n > 512 * 1024).then_some(n / 2));
    if socket.recv_buffer_size().is_ok_and(|now| now < BUFFER) {
        let _ = sizes().any(|size| socket.set_recv_buffer_size(size).is_ok());
    }
    if socket.send_buffer_size().is_ok_and(|now| now < BUFFER) {
        let _ = sizes().any(|size| socket.set_send_buffer_size(size).is_ok());
    }
}

/// What a listener needs to tell devices that its predecessor's connections
/// are gone (RFC 9000, section 10.3).  UDP says nothing when a process ends,
/// so without it a device waits for its own timeout.
///
/// Whoever knows it can end any connection of the listener.  Two listeners
/// that run at the same time must not share it: a packet that reaches the
/// wrong one would end a live connection.
#[derive(Clone)]
pub struct RestartSecret(hmac::Key);

impl RestartSecret {
    /// Derive it from a secret that outlives the process, such as the
    /// listener's private key, and what names this listener among others.
    #[must_use]
    pub fn derive(secret: &[u8], listener: &[u8]) -> Self {
        let mut context = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, secret));
        context.update(b"agentuplink MASQUE restart v1\0");
        context.update(listener);
        Self(hmac::Key::new(hmac::HMAC_SHA256, context.sign().as_ref()))
    }

    fn part(&self, name: &[u8]) -> hmac::Tag {
        hmac::sign(&self.0, name)
    }
}

impl fmt::Debug for RestartSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RestartSecret(..)")
    }
}

/// How many of these answers a listener gives at once, and how many a second
/// after that.  All devices of a full relay ask within a few seconds.  Each
/// answer is smaller than the packet it answers, so whoever asks in another's
/// name sends that other less than it could itself.
const RESETS_AT_ONCE: u64 = 16_384;
const RESETS_A_SECOND: u64 = 8_192;

/// Names connections so that the next process knows them for its own, and
/// lets through no more unknown ones than may be answered.  Quinn asks
/// `validate` only of a packet that it would answer with a reset.  Its own
/// limit is one length of time between two answers, which drops nearly all of
/// a burst.
struct AnsweredIds {
    ids: HashedConnectionIdGenerator,
    since: Instant,
    /// When the allowance is whole again, in nanoseconds after `since`.
    whole_at: AtomicU64,
}

impl AnsweredIds {
    fn new(key: u64) -> Self {
        Self {
            ids: HashedConnectionIdGenerator::from_key(key),
            since: Instant::now(),
            whole_at: AtomicU64::new(0),
        }
    }

    fn may_answer(&self, now: Instant) -> bool {
        const EACH: u64 = 1_000_000_000 / RESETS_A_SECOND;
        let now = u64::try_from((now - self.since).as_nanos()).unwrap_or(u64::MAX);
        self.whole_at
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |whole_at| {
                let whole_at = whole_at.max(now).saturating_add(EACH);
                (whole_at - now <= RESETS_AT_ONCE * EACH).then_some(whole_at)
            })
            .is_ok()
    }
}

impl ConnectionIdGenerator for AnsweredIds {
    fn generate_cid(&mut self) -> ConnectionId {
        self.ids.generate_cid()
    }

    fn validate(&self, cid: &ConnectionId) -> Result<(), InvalidCid> {
        self.ids.validate(cid)?;
        self.may_answer(Instant::now())
            .then_some(())
            .ok_or(InvalidCid)
    }

    fn cid_len(&self) -> usize {
        self.ids.cid_len()
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        self.ids.cid_lifetime()
    }
}

fn endpoint_config(restart: Option<&RestartSecret>) -> quinn::EndpointConfig {
    let Some(secret) = restart else {
        return quinn::EndpointConfig::default();
    };
    let reset = hmac::Key::new(hmac::HMAC_SHA256, secret.part(b"reset").as_ref());
    // The relay knows a connection ID of its own by a hash with this key, and
    // answers no other.
    let ids = secret.part(b"connection id");
    let ids = ids
        .as_ref()
        .iter()
        .take(8)
        .fold(0, |key, byte| key << 8 | u64::from(*byte));
    let mut config = quinn::EndpointConfig::new(Arc::new(reset));
    config
        .cid_generator(move || Box::new(AnsweredIds::new(ids)))
        .min_reset_interval(Duration::ZERO);
    config
}

fn endpoint(
    socket: std::net::UdpSocket,
    server: Option<quinn::ServerConfig>,
    restart: Option<&RestartSecret>,
) -> io::Result<quinn::Endpoint> {
    grow(&socket);
    quinn::Endpoint::new(
        endpoint_config(restart),
        server,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
}

/// Like [`quinn::Endpoint::client`], including its dual-stack IPv6 socket.
pub(crate) fn client(addr: SocketAddr) -> io::Result<quinn::Endpoint> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket.bind(&addr.into())?;
    endpoint(socket.into(), None, None)
}

pub(crate) fn server(
    config: quinn::ServerConfig,
    addr: SocketAddr,
    restart: Option<&RestartSecret>,
) -> io::Result<quinn::Endpoint> {
    endpoint(std::net::UdpSocket::bind(addr)?, Some(config), restart)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_relay_is_answered_at_once_and_a_flood_is_not() {
        let mut ids = AnsweredIds::new(7);
        let own = ids.generate_cid();
        let stranger = AnsweredIds::new(8).generate_cid();
        // Another relay's names cost none of the allowance.
        for _ in 0..2 * RESETS_AT_ONCE {
            assert!(ids.validate(&stranger).is_err());
        }
        let at = |seconds| ids.since + Duration::from_secs(seconds);
        let answered = |now| {
            (0..4 * RESETS_AT_ONCE)
                .filter(|_| ids.may_answer(now))
                .count() as u64
        };
        assert_eq!(answered(at(1)), RESETS_AT_ONCE);
        assert_eq!(answered(at(2)), RESETS_A_SECOND);
        // Quiet time saves up no more than one burst.
        assert_eq!(answered(at(3_600)), RESETS_AT_ONCE);
        assert!(ids.validate(&own).is_err());
    }

    #[test]
    fn growing_never_shrinks_a_buffer() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sizes = || {
            let socket = SockRef::from(&socket);
            (
                socket.recv_buffer_size().unwrap(),
                socket.send_buffer_size().unwrap(),
            )
        };
        let before = sizes();
        grow(&socket);
        let after = sizes();
        assert!(after.0 >= before.0 && after.1 >= before.1);
        assert!(after.0 >= 256 * 1024, "{after:?}");
    }
}
