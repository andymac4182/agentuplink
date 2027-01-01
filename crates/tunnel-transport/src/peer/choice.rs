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

use std::{collections::VecDeque, future::Future, sync::Arc, time::Duration};

use futures_util::{FutureExt as _, StreamExt as _, stream::FuturesUnordered};
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;

use mesh_transport::{
    carrier::{CarrierChoices, CarrierUpdate, attempt_order, carrier_head_start},
    pool::{LinkUsage, PoolAdapter},
};

use super::{
    ClientConnection, ClientConnectionEvents, Dialed, PeerAdmission, PeerCarrier, PeerClient,
    PeerConnectionHandle, PeerDestination, PeerKey, PeerPolicyId, PeerPool, PeerRoute,
    PeerTransportError, PeerTransportLimits, tcp::TcpDialer,
};
use crate::peer_silence::LastLook;

/// Upper bound on the delay before trying another approved carrier.
const HEAD_START: Duration = Duration::from_secs(1);

/// A stalled handshake must leave setup time for another approved carrier
/// even when the peer or global limit rules out racing a second connection.
/// Resource snapshots only choose the time slice. Every attempt still needs
/// a real permit, and no attempt can extend the caller's absolute deadline.
pub(super) fn attempt_deadline(
    budget: &mesh_transport::admission::AdmissionBudget,
    order: &[usize],
    carrier: usize,
    deadline: Instant,
) -> Instant {
    let remaining = order.iter().rev().take_while(|&&id| id != carrier).count();
    if remaining == 0 {
        return deadline;
    }
    let usage = budget.usage();
    let has_room = [usage.peer.connections, usage.global.connections]
        .iter()
        .all(|scope| scope.used < scope.maximum);
    if has_room {
        return deadline;
    }
    next_carrier_start(deadline, remaining)
}

fn next_carrier_start(deadline: Instant, waiting: usize) -> Instant {
    let now = Instant::now();
    let remaining = deadline.saturating_duration_since(now);
    deadline.min(now + carrier_head_start(remaining, waiting, HEAD_START))
}

/// How a client reaches a peer over one carrier.
pub(super) enum Dialer {
    #[cfg(feature = "http3")]
    Quic,
    Tcp(TcpDialer),
}

impl Dialer {
    pub(super) const fn carrier(&self) -> PeerCarrier {
        match self {
            #[cfg(feature = "http3")]
            Self::Quic => PeerCarrier::Http3,
            Self::Tcp(dialer) => dialer.carrier(),
        }
    }
}

/// A connection over one carrier, and what its tasks share with it.
pub(super) struct Reached {
    /// The carrier's place in the client's list.
    pub(super) carrier: usize,
    pub(super) dialed: Option<Dialed>,
    pub(super) cancel: Option<CancellationToken>,
    pub(super) phase: Arc<ClientConnectionEvents>,
    pub(super) usage: LinkUsage,
    pub(super) last_look: LastLook,
}

impl Reached {
    pub(super) fn into_parts(
        mut self,
    ) -> (
        usize,
        Dialed,
        CancellationToken,
        Arc<ClientConnectionEvents>,
        LinkUsage,
        LastLook,
    ) {
        (
            self.carrier,
            self.dialed.take().expect("a reached carrier has a dial"),
            self.cancel
                .take()
                .expect("a reached carrier has a cancellation token"),
            Arc::clone(&self.phase),
            self.usage.clone(),
            self.last_look.clone(),
        )
    }
}

impl Drop for Reached {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        if let Some(dialed) = self.dialed.take() {
            dialed.link.close(0, b"carrier attempt lost");
            dialed.driver_task.abort();
        }
    }
}

pub(super) trait CancelLosingDial {
    fn cancel_losing_dial(self);
}

impl CancelLosingDial for Reached {
    fn cancel_losing_dial(self) {
        drop(self);
    }
}

impl<T, U> CancelLosingDial for (T, U)
where
    T: CancelLosingDial,
{
    fn cancel_losing_dial(self) {
        self.0.cancel_losing_dial();
        drop(self.1);
    }
}

fn cancel_ready_dials<T, F>(trying: &mut FuturesUnordered<F>)
where
    T: CancelLosingDial,
    F: Future<Output = (usize, Result<T, PeerTransportError>)>,
{
    while let Some(Some((_, result))) = trying.next().now_or_never() {
        if let Ok(loser) = result {
            loser.cancel_losing_dial();
        }
    }
}

/// The list's order, but for the carrier to begin with.
pub(super) fn order(carriers: usize, begin_with: usize) -> Vec<usize> {
    attempt_order(carriers, begin_with)
}

/// Try the carriers in `order` until one connects: each gets a head start on
/// the next, and a failure starts the next one at once. While one of them is
/// still waiting for an answer, those that failed are tried again: a relay
/// that is starting refuses TCP at first, and says nothing over UDP. The
/// caller bounds every dial by the original absolute setup deadline. With
/// just one free slot an earlier attempt gives way to the next carrier
/// after its head start. Connected losers are closed before returning.
pub(super) async fn first_to_connect<T, F>(
    dialers: &[Dialer],
    order: &[usize],
    deadline: Instant,
    mut reach: impl FnMut(usize) -> F,
) -> Result<T, PeerTransportError>
where
    T: CancelLosingDial,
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
        // A fixed stagger can consume a short checkout deadline even with
        // spare connection permits. Share time among untried carriers only.
        // Retries of a failed candidate keep the ordinary backoff.
        let wake = if waiting.len() > 0 {
            next_carrier_start(deadline, waiting.len())
        } else {
            Instant::now() + HEAD_START
        };
        tokio::select! {
            biased;
            reached = trying.next() => match reached {
                Some((_, Ok(reached))) => {
                    // A race can finish more than one handshake in the same
                    // poll. Close successful losers before dropping the
                    // remaining in-flight dial futures below.
                    cancel_ready_dials(&mut trying);
                    return Ok(reached);
                }
                // The client is closing, or trusts nobody at the moment.
                Some((_, Err(error @ (PeerTransportError::Cancelled
                    | PeerTransportError::PinsUnavailable)))) => {
                    cancel_ready_dials(&mut trying);
                    return Err(error);
                }
                Some((carrier, Err(error))) => {
                    failed.push_back((carrier, error));
                    if trying.is_empty() && waiting.len() == 0 {
                        let named = |(carrier, error): (usize, _)| (dialers[carrier].carrier(), error);
                        return Err(all_failed(failed.into_iter().map(named).collect()));
                    }
                }
                None => {
                    cancel_ready_dials(&mut trying);
                    return Err(PeerTransportError::InvalidLimits);
                }
            },
            () = sleep_until(wake), if waiting.len() > 0 || (!failed.is_empty() && wake < deadline) => again = true,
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
    started_at: Instant,
    selection: CarrierChoices<PeerKey>,
}

impl Choices {
    pub(super) fn new(dialers: &[Dialer], limits: &PeerTransportLimits) -> Self {
        Self::for_carriers(dialers.iter().map(Dialer::carrier).collect(), limits)
    }

    pub(super) fn for_carriers(carriers: Vec<PeerCarrier>, limits: &PeerTransportLimits) -> Self {
        let count = carriers.len();
        Self {
            carriers,
            started_at: Instant::now(),
            selection: CarrierChoices::new(
                count,
                limits.max_destinations,
                limits.preferred_carrier_retry,
            ),
        }
    }

    fn elapsed(&self) -> Duration {
        Instant::now().duration_since(self.started_at)
    }
}

impl PoolAdapter for Choices {
    type Destination = PeerRoute;
    type Policy = PeerPolicyId;
    type Link = ClientConnection;
    type Admission = PeerAdmission;

    fn begin_with(&mut self, key: &PeerKey) -> usize {
        self.selection.begin_with(key)
    }

    fn connected(&mut self, key: &PeerKey, connection: &ClientConnection) {
        let carrier = connection.carrier;
        let previous = match self.selection.connected(key, carrier, self.elapsed()) {
            CarrierUpdate::Ignored => return,
            CarrierUpdate::Learned { .. } => None,
            CarrierUpdate::Changed { previous, .. } => Some(previous),
        };
        tracing::info!(
            peer_node_id = connection.identity.role_id(),
            peer_transport = self.carriers[carrier].as_str(),
            previous = previous.map(|previous| self.carriers[previous].as_str()),
            preferred = self.carriers[0].as_str(),
            "chose how to reach a relay peer"
        );
    }

    /// Without `room` for another connection the time is not used up: the next
    /// one to ask with room tries.
    fn try_better(&mut self, key: &PeerKey, connection: &ClientConnection, room: bool) -> bool {
        connection.carrier > 0 && self.selection.try_better(key, self.elapsed(), room)
    }
}

impl PeerClient {
    /// Reach destinations over `carriers`, the preferred one first, instead of
    /// over the constructor's default carrier.
    ///
    /// `tls` is the relay's peer client configuration for TCP
    /// ([`crate::RotatingPeerIdentity::tcp_client_config`]). TCP connections
    /// come from the address this client's QUIC endpoint is bound to when it
    /// has one. The next carrier is used for a destination that the ones
    /// before it do not reach, and never one that is not in the list.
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
        let source = self.endpoint.source_ip();
        let has_quic = self.endpoint.has_quic();
        self.dialers = carriers
            .iter()
            .map(|carrier| match carrier {
                PeerCarrier::Http3 if has_quic => {
                    #[cfg(feature = "http3")]
                    {
                        Ok(Dialer::Quic)
                    }
                    #[cfg(not(feature = "http3"))]
                    {
                        Err(PeerTransportError::Http3Unavailable)
                    }
                }
                PeerCarrier::Http3 => Err(PeerTransportError::Http3Unavailable),
                carrier => TcpDialer::new(*carrier, source, tls.clone()).map(Dialer::Tcp),
            })
            .collect::<Result<_, _>>()?;
        // Clones share one pool, which knows one list of carriers. This
        // client's connections are of other kinds.
        self.pool = PeerPool::default();
        self.policy = PeerPolicyId::unique();
        Ok(self)
    }

    /// What this client may reach a destination over, the preferred one first.
    #[must_use]
    pub fn carriers(&self) -> Vec<PeerCarrier> {
        self.dialers.iter().map(Dialer::carrier).collect()
    }

    /// Beside `connection`, see whether a carrier that comes before its own
    /// works again, and use that for new requests if so.
    pub(super) fn try_earlier_carriers(&self, connection: &Arc<ClientConnection>) {
        // Each new physical dial for a client with a route selector must ask
        // that selector before choosing a path.
        if self.peer_tunnel_connector.is_some() {
            return;
        }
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
        let Some(permit) = self.pool().spare_permit() else {
            return;
        };
        let connection = match self
            .dial_with(permit, destination, local_generation, deadline, earlier)
            .await
        {
            Ok(connection) => connection,
            Err(error) => {
                tracing::debug!(%error, "no preferred transport reaches the relay peer yet");
                return;
            }
        };
        let key = connection.destination.clone().into_key(self.policy);
        self.pool().prefer(key, connection).await;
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
        let permit = self.pool().link_permit(deadline).await?;
        self.dial_with(
            permit,
            connection.destination.clone(),
            local_generation,
            deadline,
            &order,
        )
        .await
    }
}

impl PeerConnectionHandle {
    /// What this connection runs over.
    #[must_use]
    pub fn carrier(&self) -> PeerCarrier {
        self.inner.runs_over
    }
}

#[cfg(all(test, feature = "http3"))]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    impl CancelLosingDial for usize {
        fn cancel_losing_dial(self) {}
    }

    struct CancelOnDrop(Arc<AtomicBool>);

    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_winning_carrier_cancels_still_running_dials() {
        let dialers = [Dialer::Quic, Dialer::Quic];
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = cancelled.clone();
        let deadline = Instant::now() + Duration::from_secs(3);
        let reached = first_to_connect(&dialers, &[0, 1], deadline, move |carrier| {
            let flag = flag.clone();
            async move {
                if carrier == 0 {
                    let _guard = CancelOnDrop(flag);
                    std::future::pending::<Result<usize, PeerTransportError>>().await
                } else {
                    Ok(carrier)
                }
            }
        })
        .await
        .expect("the second carrier connects");
        assert_eq!(reached, 1);
        assert!(cancelled.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn a_short_setup_budget_staggers_all_approved_carriers_before_the_deadline() {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(240);
        let dialers = [Dialer::Quic, Dialer::Quic, Dialer::Quic];
        let mut starts = Vec::new();
        let winner = first_to_connect(&dialers, &[2, 0, 1], deadline, |id| {
            starts.push((id, start.elapsed().as_millis()));
            async move {
                if id != 1 {
                    sleep_until(deadline).await;
                    Err(PeerTransportError::Timeout)
                } else {
                    Ok(id)
                }
            }
        })
        .await
        .expect("the third carrier can still use its share");
        assert_eq!(winner, 1);
        assert_eq!(starts, [(2, 0), (0, 80), (1, 160)]);
        assert!(Instant::now() < deadline);
    }

    struct Candidate {
        carrier: usize,
        cancelled: Arc<[AtomicBool; 2]>,
    }

    impl CancelLosingDial for Candidate {
        fn cancel_losing_dial(self) {
            self.cancelled[self.carrier].store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_completed_losing_connection_is_closed_too() {
        let dialers = [Dialer::Quic, Dialer::Quic];
        let started = Arc::new(Notify::new());
        let cancelled = Arc::new([AtomicBool::new(false), AtomicBool::new(false)]);
        let gate = started.clone();
        let flags = cancelled.clone();
        let deadline = Instant::now() + Duration::from_secs(3);
        let reached = first_to_connect(&dialers, &[0, 1], deadline, move |carrier| {
            let gate = gate.clone();
            let cancelled = flags.clone();
            async move {
                if carrier == 0 {
                    gate.notified().await;
                } else {
                    gate.notify_one();
                }
                Ok(Candidate { carrier, cancelled })
            }
        })
        .await
        .expect("the second carrier wins the race");
        assert_eq!(reached.carrier, 1);
        assert!(!cancelled[1].load(Ordering::SeqCst));
        assert!(cancelled[0].load(Ordering::SeqCst));
    }

    impl CancelLosingDial for (mesh_transport::admission::AdmissionReservation, usize) {
        fn cancel_losing_dial(self) {
            drop(self);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_handshake_yields_the_last_slot_before_the_setup_deadline() {
        use mesh_transport::admission::{
            AdmissionBudgetDirectory, AdmissionLimits, AdmissionResource,
        };

        for (peer, global) in [(1, 2), (2, 1)] {
            let directory = AdmissionBudgetDirectory::new(
                AdmissionLimits::new(peer, 2, 4, 64),
                AdmissionLimits::new(global, 2, 4, 64),
                2,
            )
            .unwrap();
            let budget = directory.budget_for("limited".to_owned()).unwrap();
            let mut first = Some(
                budget
                    .try_reserve(AdmissionResource::Connections, 1)
                    .unwrap(),
            );
            let start = Instant::now();
            let deadline = start + Duration::from_millis(800);
            let order = [1, 0];
            let (winner, carrier) =
                first_to_connect(&[Dialer::Quic, Dialer::Quic], &order, deadline, |id| {
                    let initial = first.take();
                    let budget = budget.clone();
                    async move {
                        let permit =
                            PeerClient::reserve_carrier_attempt(&budget, initial, deadline).await?;
                        let until = attempt_deadline(&budget, &order, id, deadline);
                        if id == 1 {
                            assert_eq!(until, start + Duration::from_millis(400));
                            tokio::time::sleep_until(until).await;
                            Err(PeerTransportError::Timeout)
                        } else {
                            assert_eq!(until, deadline);
                            Ok((permit, id))
                        }
                    }
                })
                .await
                .unwrap();
            assert_eq!(carrier, 0);
            assert!(Instant::now() < deadline);
            for scope in [budget.usage().peer, budget.usage().global] {
                assert_eq!(scope.connections.high_water, 1);
                assert_eq!(scope.connections.used, 1);
                assert_eq!(scope.queued_work.used, 0);
            }
            drop(winner);
            assert_eq!(budget.usage().global.connections.used, 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn simultaneous_carrier_handshakes_each_hold_connection_admission() {
        use mesh_transport::admission::{
            AdmissionBudgetDirectory, AdmissionLimits, AdmissionReservation, AdmissionResource,
        };

        let directory = AdmissionBudgetDirectory::new(
            AdmissionLimits::new(2, 1, 2, 1),
            AdmissionLimits::new(2, 1, 2, 1),
            1,
        )
        .unwrap();
        let budget = directory.budget_for("relay-a".to_owned()).unwrap();
        let initial = budget
            .try_reserve(AdmissionResource::Connections, 1)
            .unwrap();
        let mut first = Some(initial);
        let attempt_budget = budget.clone();
        let deadline = Instant::now() + Duration::from_secs(3);
        let dialers = [Dialer::Quic, Dialer::Quic];

        let (winner_admission, carrier) =
            first_to_connect(&dialers, &[0, 1], deadline, |carrier| {
                let initial = first.take();
                let budget = attempt_budget.clone();
                async move {
                    let admission =
                        PeerClient::reserve_carrier_attempt(&budget, initial, deadline).await?;
                    if carrier == 0 {
                        std::future::pending::<
                            Result<(AdmissionReservation, usize), PeerTransportError>,
                        >()
                        .await
                    } else {
                        Ok((admission, carrier))
                    }
                }
            })
            .await
            .expect("the second carrier reaches first");

        assert_eq!(carrier, 1);
        assert_eq!(budget.usage().peer.connections.high_water, 2);
        assert_eq!(budget.usage().peer.connections.used, 1);
        drop(winner_admission);
        assert_eq!(budget.usage().peer.connections.used, 0);
    }

    #[test]
    fn dropping_an_unselected_reached_carrier_cancels_its_connection() {
        let cancel = CancellationToken::new();
        let reached = Reached {
            carrier: 1,
            dialed: None,
            cancel: Some(cancel.clone()),
            phase: Arc::new(ClientConnectionEvents::default()),
            usage: LinkUsage::new(1),
            last_look: LastLook::default(),
        };

        drop(reached);
        assert!(cancel.is_cancelled());
    }
}
