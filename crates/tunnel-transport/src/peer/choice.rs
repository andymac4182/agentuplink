//! Which carrier reaches each peer, of those that the client may use.
//!
//! A client has a list. A destination is dialed over the first carrier in it,
//! and over the next one when that fails or takes long. Whatever connects
//! first is used, and the next dial begins with it. While it is not the first
//! of the list, the earlier ones are tried again from time to time, beside the
//! connection in use. When one of them works, new requests go there, and those
//! under way end where they are. A carrier that keeps failing after such a
//! return is tried less and less often, so nothing swings back and forth.
//!
//! Nothing outside the list is ever used, whoever stands in the way. Every
//! carrier proves both relays' keys the same way ([`super::tcp`]), so what
//! someone in between can bring about is a slower one of the list, or none.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    sync::Arc,
    time::Duration,
};

use futures_util::{StreamExt as _, stream::FuturesUnordered};
use tokio::{
    sync::Semaphore,
    time::{Instant, sleep},
};
use tokio_util::sync::CancellationToken;

use super::{
    ClientConnection, ClientConnectionEvents, Dialed, PERMITS_TO_TRY, PeerCarrier, PeerClient,
    PeerConnectionHandle, PeerDestination, PeerPoolShared, PeerTransportError, PeerTransportLimits,
    PoolCommand, tcp::TcpDialer,
};
use crate::peer_silence::LastLook;

/// How long a carrier may take before the next one is tried beside it. A
/// handshake between continents takes less.
const HEAD_START: Duration = Duration::from_secs(1);

/// The longest wait before the earlier carriers of a list are tried again, in
/// first waits.
const LONGEST_WAIT: u32 = 20;

/// How a client reaches a peer over one carrier.
pub(super) enum Dialer {
    Quic,
    Tcp(TcpDialer),
}

impl Dialer {
    pub(super) const fn carrier(&self) -> PeerCarrier {
        match self {
            Self::Quic => PeerCarrier::Http3,
            Self::Tcp(dialer) => dialer.carrier(),
        }
    }
}

/// A connection over one carrier, and what its tasks share with it.
pub(super) struct Reached {
    /// The carrier's place in the client's list.
    pub(super) carrier: usize,
    pub(super) dialed: Dialed,
    pub(super) cancel: CancellationToken,
    pub(super) phase: Arc<ClientConnectionEvents>,
    pub(super) stream_permits: Arc<Semaphore>,
    pub(super) last_look: LastLook,
}

/// The list's order, but for the carrier to begin with.
pub(super) fn order(carriers: usize, begin_with: usize) -> Vec<usize> {
    std::iter::once(begin_with)
        .chain((0..carriers).filter(|carrier| *carrier != begin_with))
        .collect()
}

/// Try the carriers in `order` until one connects: each gets a head start on
/// the next, and a failure starts the next one at once. While one of them is
/// still waiting for an answer, those that failed are tried again: a relay
/// that is starting refuses TCP at first, and says nothing over UDP.
pub(super) async fn first_to_connect<T, F>(
    dialers: &[Dialer],
    order: &[usize],
    reach: impl Fn(usize) -> F,
) -> Result<T, PeerTransportError>
where
    F: Future<Output = Result<T, PeerTransportError>>,
{
    let mut waiting = order.iter().copied();
    let mut trying = FuturesUnordered::new();
    let mut failed: VecDeque<(usize, PeerTransportError)> = VecDeque::new();
    let mut again = false;
    loop {
        let next = match waiting.next() {
            None if again => failed.pop_front().map(|(carrier, _)| carrier),
            next => next,
        };
        if let Some(carrier) = next {
            let reached = reach(carrier);
            trying.push(async move { (carrier, reached.await) });
        }
        again = false;
        tokio::select! {
            biased;
            reached = trying.next() => match reached {
                Some((_, Ok(reached))) => return Ok(reached),
                // The client is closing, or trusts nobody at the moment.
                Some((_, Err(error @ (PeerTransportError::Cancelled
                    | PeerTransportError::PinsUnavailable)))) => return Err(error),
                Some((carrier, Err(error))) => {
                    failed.push_back((carrier, error));
                    if trying.is_empty() && waiting.len() == 0 {
                        let named = |(carrier, error): (usize, _)| (dialers[carrier].carrier(), error);
                        return Err(all_failed(failed.into_iter().map(named).collect()));
                    }
                }
                None => return Err(PeerTransportError::InvalidLimits),
            },
            () = sleep(HEAD_START), if waiting.len() > 0 || !failed.is_empty() => again = true,
        }
    }
}

/// One error for all carriers, which says what happened to each.
fn all_failed(mut failed: Vec<(PeerCarrier, PeerTransportError)>) -> PeerTransportError {
    if failed.len() == 1 {
        return failed.remove(0).1;
    }
    let is_timeout = |error: &PeerTransportError| matches!(error, PeerTransportError::Timeout);
    if failed.iter().all(|(_, error)| is_timeout(error)) {
        return PeerTransportError::Timeout;
    }
    // A peer that answered with the wrong key matters more than one that did
    // not answer.
    let untrusted =
        |error: &PeerTransportError| matches!(error, PeerTransportError::Authentication(_));
    if let Some(place) = failed.iter().position(|(_, error)| untrusted(error)) {
        return failed.swap_remove(place).1;
    }
    let each: Vec<String> = failed
        .iter()
        .map(|(carrier, error)| format!("{carrier}: {error}"))
        .collect();
    PeerTransportError::Quic(format!(
        "no listed transport reached the peer ({})",
        each.join("; ")
    ))
}

/// What a client's pool knows of the carriers to each destination.
pub(super) struct Choices {
    carriers: Vec<PeerCarrier>,
    /// How many destinations are remembered.
    most: usize,
    first_wait: Duration,
    known: HashMap<PeerDestination, Choice>,
}

struct Choice {
    /// What connected last.
    carrier: usize,
    since: Instant,
    /// When to try the earlier ones again, and how long to wait after that.
    again: Instant,
    wait: Duration,
}

impl Choices {
    pub(super) fn new(dialers: &[Dialer], limits: &PeerTransportLimits) -> Self {
        Self {
            carriers: dialers.iter().map(Dialer::carrier).collect(),
            most: limits.max_destinations,
            first_wait: limits.preferred_carrier_retry,
            known: HashMap::new(),
        }
    }

    pub(super) fn begin_with(&self, destination: &PeerDestination) -> usize {
        self.known
            .get(destination)
            .map_or(0, |choice| choice.carrier)
    }

    /// `connection` is the one to use from now on.
    pub(super) fn connected(&mut self, connection: &ClientConnection) {
        let carrier = connection.carrier;
        let Some(previous) = self.note(&connection.destination, carrier, Instant::now()) else {
            return;
        };
        tracing::info!(
            peer_node_id = connection.identity.role_id(),
            peer_transport = self.carriers[carrier].as_str(),
            previous = previous.map(|previous| self.carriers[previous].as_str()),
            preferred = self.carriers[0].as_str(),
            "chose how to reach a relay peer"
        );
    }

    /// Remember that `carrier` works for `destination`. Answers what was used
    /// before when that changed.
    fn note(
        &mut self,
        destination: &PeerDestination,
        carrier: usize,
        now: Instant,
    ) -> Option<Option<usize>> {
        if self.carriers.len() < 2 {
            return None;
        }
        let longest = self.first_wait * LONGEST_WAIT;
        if let Some(choice) = self.known.get_mut(destination) {
            let previous = choice.carrier;
            if previous == carrier {
                return None;
            }
            // Back on a better one, the wait is kept: should that one fail
            // soon, the next return to it takes longer.
            if carrier > previous {
                choice.wait = if now.duration_since(choice.since) > longest {
                    self.first_wait
                } else {
                    (choice.wait * 2).min(longest)
                };
            }
            choice.carrier = carrier;
            choice.since = now;
            choice.again = now + choice.wait;
            return Some(Some(previous));
        }
        if self.known.len() >= self.most {
            let oldest = self.known.iter().min_by_key(|(_, choice)| choice.since);
            if let Some(oldest) = oldest.map(|(destination, _)| destination.clone()) {
                self.known.remove(&oldest);
            }
        }
        let choice = Choice {
            carrier,
            since: now,
            again: now + self.first_wait,
            wait: self.first_wait,
        };
        self.known.insert(destination.clone(), choice);
        Some(None)
    }

    /// Whether whoever asks should now try the carriers that come before the
    /// one that `connection` uses.
    ///
    /// Without `room` for another connection the time is not used up: the next
    /// one to ask with room tries.
    pub(super) fn try_earlier(&mut self, connection: &ClientConnection, room: bool) -> bool {
        connection.carrier > 0 && room && self.is_time(&connection.destination, Instant::now())
    }

    fn is_time(&mut self, destination: &PeerDestination, now: Instant) -> bool {
        let longest = self.first_wait * LONGEST_WAIT;
        match self.known.get_mut(destination) {
            Some(choice) if choice.again <= now => {
                choice.wait = (choice.wait * 2).min(longest);
                choice.again = now + choice.wait;
                true
            }
            _ => false,
        }
    }
}

impl PeerClient {
    /// Reach destinations over `carriers`, the preferred one first, instead of
    /// over HTTP/3 alone.
    ///
    /// `tls` is the relay's peer client configuration for TCP
    /// ([`crate::RotatingPeerIdentity::tcp_client_config`]). TCP connections
    /// come from the address this client's QUIC endpoint is bound to. The next
    /// carrier is used for a destination that the ones before it do not reach,
    /// and never one that is not in the list.
    ///
    /// # Errors
    /// The list is empty or names a carrier twice, or the configuration cannot
    /// serve one of them.
    pub fn with_carriers(
        mut self,
        carriers: &[PeerCarrier],
        tls: rustls::ClientConfig,
    ) -> Result<Self, PeerTransportError> {
        let twice = |(place, carrier)| carriers[..place].contains(carrier);
        if carriers.is_empty() || carriers.iter().enumerate().any(twice) {
            return Err(PeerTransportError::InvalidLimits);
        }
        let source = self.endpoint.local_addr().ok().map(|local| local.ip());
        self.dialers = carriers
            .iter()
            .map(|carrier| match carrier {
                PeerCarrier::Http3 => Ok(Dialer::Quic),
                carrier => TcpDialer::new(*carrier, source, tls.clone(), false).map(Dialer::Tcp),
            })
            .collect::<Result<_, _>>()?;
        // Clones share one pool, which finds a connection by its destination
        // alone. This client's connections are of other kinds.
        self.state = PeerPoolShared::new();
        Ok(self)
    }

    /// What this client may reach a destination over, the preferred one first.
    #[must_use]
    pub fn carriers(&self) -> Vec<PeerCarrier> {
        let mut carriers = Vec::new();
        for dialer in self.with_its_nearby().flat_map(|it| it.dialers.iter()) {
            let carrier = dialer.carrier();
            // A secondary pool can use the primary pool's fallback. Each
            // carrier must still produce just one series in diagnostics.
            if !carriers.contains(&carrier) {
                carriers.push(carrier);
            }
        }
        carriers
    }

    /// Beside `connection`, see whether a carrier that comes before its own
    /// works again, and use that for new requests if so.
    pub(super) fn try_earlier_carriers(&self, connection: &Arc<ClientConnection>) {
        let earlier: Vec<usize> = (0..connection.carrier).collect();
        let destination = connection.destination.clone();
        // It must not keep the pool alive after the last client is gone.
        let client = self.clone();
        tokio::spawn(async move {
            let cancel = client.cancel.clone();
            let attempt = client.reconnect_earlier(destination, &earlier);
            tokio::select! {
                biased;
                () = cancel.cancelled() => {}
                () = attempt => {}
            }
        });
    }

    async fn reconnect_earlier(&self, destination: PeerDestination, earlier: &[usize]) {
        let local_generation = self
            .local_identity
            .as_ref()
            .map_or(0, |identity| identity.generation());
        let deadline = Instant::now() + self.limits.handshake_timeout;
        let needed = u32::try_from(PERMITS_TO_TRY).unwrap_or(u32::MAX);
        let Ok(mut permits) = self.connections.clone().try_acquire_many_owned(needed) else {
            return;
        };
        let Some(permit) = permits.split(1) else {
            return;
        };
        // That leaves the last free one for others.
        drop(permits);
        let connection = match self
            .dial_with(
                permit.into(),
                destination,
                local_generation,
                deadline,
                earlier,
            )
            .await
        {
            Ok(connection) => connection,
            Err(error) => {
                tracing::debug!(%error, "no preferred transport reaches the relay peer yet");
                return;
            }
        };
        let offered = connection.clone();
        let taken = self
            .ask_pool(|reply| PoolCommand::Prefer {
                connection: offered,
                reply,
            })
            .await;
        if taken != Some(true) {
            let _ = connection
                .shutdown_until(Instant::now() + self.limits.drain_timeout)
                .await;
        }
    }

    /// Connect once more to where `connection` leads, beginning with its
    /// carrier.
    pub(super) async fn dial_beside(
        &self,
        connection: &ClientConnection,
    ) -> Result<Arc<ClientConnection>, PeerTransportError> {
        let local_generation = self
            .local_identity
            .as_ref()
            .map_or(0, |identity| identity.generation());
        let deadline = Instant::now() + self.limits.handshake_timeout;
        let order = order(self.dialers.len(), connection.carrier);
        self.dial(
            connection.destination.clone(),
            local_generation,
            deadline,
            &order,
            super::DialCapacity::default(), // A speculative dial has no rotation slot.
        )
        .await
    }

    /// Offer the pool a connection made beside a silent one. One that the pool
    /// does not take is closed.
    pub(super) async fn replace_silent(&self, connection: &Arc<ClientConnection>) -> bool {
        let offered = connection.clone();
        let taken = self
            .ask_pool(|reply| PoolCommand::Replace {
                connection: offered,
                reply,
            })
            .await;
        if taken == Some(true) {
            return true;
        }
        let _ = connection
            .shutdown_until(Instant::now() + self.limits.drain_timeout)
            .await;
        false
    }
}

impl PeerConnectionHandle {
    /// What this connection runs over.
    #[must_use]
    pub fn carrier(&self) -> PeerCarrier {
        self.inner.runs_over
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WAIT: Duration = Duration::from_secs(30);

    fn choices() -> (Choices, PeerDestination) {
        let mut choices = Choices::new(&[], &PeerTransportLimits::default());
        choices.carriers = vec![PeerCarrier::Http3, PeerCarrier::Http2];
        choices.first_wait = WAIT;
        let address = "192.0.2.1:443".parse().expect("address");
        (choices, PeerDestination::new(address, "relay.test"))
    }

    /// When the preferred carrier is tried again after `from`, looking each
    /// second as a busy relay would.
    fn next_try(choices: &mut Choices, destination: &PeerDestination, from: Instant) -> Duration {
        (0..100_000)
            .map(Duration::from_secs)
            .find(|passed| choices.is_time(destination, from + *passed))
            .expect("tried again")
    }

    #[test]
    fn a_preferred_carrier_that_stays_away_is_tried_less_and_less_often() {
        let (mut choices, destination) = choices();
        let mut now = Instant::now();
        assert_eq!(choices.note(&destination, 1, now), Some(None));
        assert_eq!(choices.begin_with(&destination), 1);
        for expected in [30, 60, 120, 240, 480, 600, 600] {
            let waited = next_try(&mut choices, &destination, now);
            assert_eq!(waited, Duration::from_secs(expected));
            now += waited;
        }
    }

    #[test]
    fn a_carrier_that_comes_and_goes_does_not_drag_the_calls_with_it() {
        let (mut choices, destination) = choices();
        let start = Instant::now();
        let mut now = start;
        choices.note(&destination, 0, now);
        let mut changes = 0;
        // It fails a second after each return.
        while now < start + Duration::from_secs(3_600) {
            now += Duration::from_secs(1);
            assert_eq!(choices.note(&destination, 1, now), Some(Some(0)));
            now += next_try(&mut choices, &destination, now);
            assert_eq!(choices.note(&destination, 0, now), Some(Some(1)));
            changes += 1;
        }
        assert!(changes <= 10, "{changes} returns in an hour");

        // Once it has held for long, a failure counts as the first again.
        now += WAIT * (LONGEST_WAIT + 1);
        choices.note(&destination, 1, now);
        assert_eq!(next_try(&mut choices, &destination, now), WAIT);
    }

    #[test]
    fn only_so_many_destinations_are_remembered() {
        let (mut choices, _) = choices();
        choices.most = 4;
        let now = Instant::now();
        for port in 1..=9_u16 {
            let address = std::net::SocketAddr::from(([192, 0, 2, 1], port));
            let destination = PeerDestination::new(address, "relay.test");
            choices.note(&destination, 1, now + Duration::from_secs(u64::from(port)));
            assert_eq!(choices.begin_with(&destination), 1);
        }
        assert_eq!(choices.known.len(), 4);
    }

    #[test]
    fn the_carrier_that_worked_last_is_tried_first() {
        assert_eq!(order(3, 0), [0, 1, 2]);
        assert_eq!(order(3, 2), [2, 0, 1]);
        assert_eq!(order(1, 0), [0]);
    }
}
