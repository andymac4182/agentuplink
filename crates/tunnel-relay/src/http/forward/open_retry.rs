//! The OPEN of a forwarded call, and the further tries of a call that waited
//! for a full exit (task row M6-C862).
//!
//! In a data rotation the owner holds only a few new OPENs, and in a data
//! recovery none. It refuses the others at once and sends nothing for them. A
//! call that had waited for its slot used to give the slot back then. The
//! next call in the queue took it and was refused too, so one freeze could
//! empty the queue. Such a call now keeps its slot and tries again.
//!
//! It tries again only after the two typed refusals that prove nothing was
//! sent, and only until the deadline of its wait. Nothing has read its body,
//! or the body was taken back from an owner that never read it ([`rewind`]).
//! Before each try the relay reads the grant and the owner again.
//!
//! Any call is tried again while its exit moves from one relay to another
//! (task row M7-C238), after the refusals that prove the same. It has one
//! deadline for all of this, two seconds after its first try. It gives its
//! relay-wide permit back before it waits for anything, so a device on its way
//! takes no place from another. The calls for one device share one look for it.
//!
//! Where `exit_group_move` is on, a group's call goes to another exit when the
//! way to its exit's relay failed (task row GROUP-05). That is certain to send
//! nothing twice because the request only ever follows an open that succeeded:
//! see `docs/exit-groups-lost-relay.md`.
//!
//! A call whose way to the owner's relay broke a moment ago waits in the same
//! way for as long at most (task row M7-C263). Nothing was dialled for it.
//! When the way is back, the owner is read again. A call also waits like this
//! at a relay that has just lost its way to most others and is not ready for
//! that reason. A relay that has stopped, or is known to be gone, has let its
//! devices go, so a call for one of those looks for where it went.

use tokio::time::{Instant, sleep, timeout_at};

use super::super::exit_node_group::select_device;
use super::*;
use crate::peer_runtime::{ForwardHints, PeerExchange, peer_readiness::WayTo};
use crate::routing::{MAX_MOVE_WAIT, OwnerRoutingError, Whereabouts};
use tunnel_catalog::OwnerToken;
use tunnel_transport::PeerTransportError;

/// The delays between two tries at another relay's exit. An ingress gets no
/// signal when the owner is ready again. The delay doubles up to the owner's
/// own retry hint.
const FIRST_DELAY: Duration = Duration::from_millis(50);
const LONGEST_DELAY: Duration = Duration::from_millis(OWNER_NOT_READY_RETRY_AFTER_MS);

/// How long a call goes on while its exit is not ready and has not been seen
/// to move. A relay lets an exit go within a tenth of a second.
const LONGEST_LETTING_GO: Duration = Duration::from_millis(500);
/// How often a call that waited looks for a free relay-wide permit.
const PERMIT_DELAY: Duration = Duration::from_millis(20);

/// A call that its owner took.
pub(super) enum Opened {
    Local {
        registration: Box<HttpStreamRegistration>,
        opening: HttpOpening,
    },
    Remote(OpenedRemote),
}

/// A call that is open at a remote owner.
pub(super) struct OpenedRemote {
    pub(super) hop: RemoteHop,
    pub(super) request_id: String,
    pub(super) aggregate: Arc<HopAggregate>,
    /// Whether both relays agree on BODY_ZSTD records for this hop. An
    /// unanswered hop tells it with the owner's answer.
    pub(super) body_zstd: BodyZstdAnswer,
}

/// When the request may follow the envelope to a remote owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RequestStart {
    /// At once.  What went is kept until the owner has answered.
    AtOnce,
    /// Once the owner has admitted it.
    Admitted,
}

/// A stream open at the remote owner.
pub(super) enum RemoteHop {
    Admitted(Box<RemoteConsumerAdmission>),
    Unanswered(Box<UnansweredHop>),
}

/// A stream whose owner has yet to admit or refuse it.
pub(super) struct UnansweredHop {
    pub(super) exchange: PeerExchange,
    pub(super) answer_by: tokio::time::Instant,
    pub(super) fault: PeerFaultObserver,
    pub(super) asked_body_zstd: AskBodyZstd,
}

/// Why the owner did not take a call.
pub(super) enum OpenRefusal {
    Local(RelayError),
    /// This relay's own actor did not answer in time, so the outcome is
    /// unknown.
    LocalTimeout,
    Peer(PeerRuntimeError),
}

/// Why an exit takes no new call for a moment. Nothing was sent to it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NotReady {
    /// A scheduled data rotation, and the owner's hold is full or too slow.
    Freeze,
    /// The owner has no usable data connection or has paused new OPENs.
    Recovery,
}

impl OpenRefusal {
    /// `None` for every other refusal. Those are final, and some of them do
    /// not say whether the call ran.
    fn not_ready(&self) -> Option<NotReady> {
        match self {
            Self::Local(RelayError::RotationFreeze)
            | Self::Peer(PeerRuntimeError::RotationFreeze { .. }) => Some(NotReady::Freeze),
            Self::Local(RelayError::OwnerNotReady)
            | Self::Peer(PeerRuntimeError::OwnerNotReady { .. }) => Some(NotReady::Recovery),
            Self::Local(_) | Self::LocalTimeout | Self::Peer(_) => None,
        }
    }

    /// Whether an exit on its way to another relay gives this answer. Nothing
    /// was sent to it.
    pub(super) fn while_moving(&self) -> bool {
        matches!(
            self,
            Self::Local(RelayError::OwnerNotReady | RelayError::DeviceOffline)
                | Self::Peer(
                    PeerRuntimeError::OwnerNotReady { .. }
                        | PeerRuntimeError::OwnerChanged { .. }
                        | PeerRuntimeError::Routing(OwnerRoutingError::NoLiveOwner(_))
                )
        )
    }

    /// Whether the way to the exit's relay failed. This says nothing of what
    /// was sent, see [`Refused::unsent`]. Every answer about permission or trust
    /// is final, as is anything that is not listed here.
    fn way_failed(&self) -> bool {
        matches!(
            self,
            Self::Peer(
                PeerRuntimeError::PeerAbsent { .. }
                    | PeerRuntimeError::Transport(
                        PeerTransportError::Capacity
                            | PeerTransportError::GoAway
                            | PeerTransportError::Timeout
                            | PeerTransportError::Silent
                            | PeerTransportError::Quic(_)
                            | PeerTransportError::H3(_)
                    )
                    | PeerRuntimeError::NotReached(
                        PeerTransportError::Timeout
                            | PeerTransportError::Silent
                            | PeerTransportError::Quic(_)
                            | PeerTransportError::H3(_)
                    )
            )
        )
    }

    /// Whether this relay did not even try, because the owner's relay does not
    /// answer.
    fn way_broke(&self) -> bool {
        matches!(self, Self::Peer(PeerRuntimeError::PeerAbsent { .. }))
    }

    /// Whether the owner that was asked said that it has the exit no more.
    fn ends_owner(&self) -> bool {
        matches!(
            self,
            Self::Local(RelayError::DeviceOffline)
                | Self::Peer(PeerRuntimeError::OwnerChanged { .. })
        )
    }

    pub(super) fn into_response(self) -> Response {
        match self {
            Self::Local(error) => local_consumer_admission_response("http-forward", error),
            Self::LocalTimeout => gateway_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "REVERSE_CHANNEL_INTERRUPTED",
                "unknown",
            ),
            Self::Peer(error) => peer_failure_response(error),
        }
    }
}

/// Ask the owner to open the call. Each call of this is one OPEN with its own
/// request id.
#[allow(clippy::too_many_arguments)] // The exact grant, caller and route of one OPEN.
pub(super) async fn open_exchange(
    state: &HttpState,
    route: ForwardRoute,
    prepared: &PreparedForward,
    grant: tunnel_catalog::GrantSnapshot,
    opening: HttpOpening,
    validated: &tunnel_catalog::ValidatedAccessToken,
    bearer_token: &str,
    start: RequestStart,
    watch: Option<&Arc<CallWatch>>,
) -> Result<Opened, OpenRefusal> {
    let service_id = prepared.service_id;
    let Some((peer, route @ OwnerRoute::Remote { .. })) = route else {
        let open = state.handle.open_http_stream(
            validated.consumer.clone(),
            prepared.scope.device_id,
            service_id,
            grant,
            validated.expires_at,
            HttpRoute::Local(opening),
            prepared.export.body_zstd,
        );
        return match timeout(state.limits.operation_timeout, open).await {
            Ok(Ok(registration)) => Ok(Opened::Local {
                registration: Box::new(registration),
                opening,
            }),
            Ok(Err(error)) => Err(OpenRefusal::Local(error)),
            Err(_) => Err(OpenRefusal::LocalTimeout),
        };
    };
    let request_id = Uuid::new_v4().to_string();
    let fault = PeerFaultObserver::new(
        PeerFaultRole::Ingress,
        PeerFaultContext::for_owner(
            route.owner_token(),
            Some(service_id),
            Some(request_id.clone()),
        ),
    );
    // Before anything is opened on the owner: without the peer's shared
    // aggregate the hop would be unbounded across streams, so it is refused
    // as the peer byte budget being unavailable (`PEER_UNAVAILABLE`,
    // `not_dispatched`).
    let Some(aggregate) = state
        .handle
        .http_hop_aggregates()
        .for_peer(&route.owner_token().node_id)
        .await
    else {
        let error = PeerRuntimeError::Transport(PeerTransportError::Capacity);
        state.handle.record_peer_fault(&fault, &error);
        return Err(OpenRefusal::Peer(error));
    };
    // This relay packs what the caller sends and unpacks the answer.
    let ask_body_zstd = AskBodyZstd::new(
        prepared.export.body_zstd && state.limits.http_body_zstd,
        state
            .handle
            .http_forward_diagnostics()
            .body_zstd()
            .busy()
            .is_busy(),
    );
    let answer_by = tokio::time::Instant::now() + state.limits.operation_timeout;
    let open = open_remote_http_exchange(
        &peer,
        &route,
        service_id,
        bearer_token,
        request_id.clone(),
        fault.diagnostic(),
        ForwardHints {
            body_zstd: ask_body_zstd.asks(),
            opening,
            reopens: opening == HttpOpening::BodylessRead && state.limits.http_open_reservations,
        },
        prepared.ask.operation(),
    );
    let exchange = match tokio::time::timeout_at(answer_by, open).await {
        Ok(Ok(exchange)) => exchange,
        Ok(Err(error)) => return Err(Unanswered::Refused(error).refusal(&state.handle, &fault)),
        Err(_) => return Err(Unanswered::Late.refusal(&state.handle, &fault)),
    };
    let body_zstd = BodyZstdAnswer::default();
    if !ask_body_zstd.asks() {
        body_zstd.tell(false);
    }
    if start == RequestStart::AtOnce {
        return Ok(Opened::Remote(OpenedRemote {
            hop: RemoteHop::Unanswered(Box::new(UnansweredHop {
                exchange,
                answer_by,
                fault,
                asked_body_zstd: ask_body_zstd,
            })),
            request_id,
            aggregate,
            body_zstd,
        }));
    }
    let (send, recv) = exchange.split();
    let mut admission = RemoteConsumerAdmission::new(request_id.clone(), send, recv);
    match tokio::time::timeout_at(answer_by, admission.accept_response()).await {
        Ok(Ok(response)) => {
            hear_exit(watch, &response);
            fault.mark(PeerOpenDiagnosticStage::Body);
            tell_body_zstd(
                &state.handle,
                ask_body_zstd,
                &response,
                &request_id,
                &body_zstd,
            );
            Ok(Opened::Remote(OpenedRemote {
                hop: RemoteHop::Admitted(Box::new(admission)),
                request_id,
                aggregate,
                body_zstd,
            }))
        }
        Ok(Err(error)) => Err(Unanswered::Refused(error).refusal(&state.handle, &fault)),
        Err(_) => Err(Unanswered::Late.refusal(&state.handle, &fault)),
    }
}

/// Take what an admitting owner says about BODY_ZSTD records.
pub(super) fn tell_body_zstd(
    handle: &RelayHandle,
    asked: AskBodyZstd,
    response: &http::Response<()>,
    request_id: &str,
    answer: &BodyZstdAnswer,
) {
    let said = PeerBodyZstd::read(response.headers());
    handle
        .http_forward_diagnostics()
        .body_zstd()
        .hop(HopOutcome::at_ingress(asked, said), request_id);
    answer.tell(asked.asks() && said == PeerBodyZstd::V1);
}

/// The call as it was checked again for its next try.
pub(super) struct NextTry {
    pub(super) authorized: AuthorizedForward,
    pub(super) route: Result<ForwardRoute, PeerRuntimeError>,
    pub(super) permit: OwnedSemaphorePermit,
}

/// What a call holds of this relay between two tries.
pub(super) struct Held<'a> {
    pub(super) relay: OwnedSemaphorePermit,
    pub(super) slot: &'a mut ScopedAdmissionPermit,
}

/// An OPEN that was refused.
pub(super) struct Refused {
    pub(super) scope: OwnerScope,
    /// Who had the exit, as far as this relay knew.
    pub(super) owner: Option<OwnerToken>,
    pub(super) refusal: OpenRefusal,
    /// Nothing of the request has been handed to a link, because the open did
    /// not succeed. At the most the owner has the envelope, which calls no
    /// service.
    pub(super) unsent: bool,
}

/// The further tries of one call.
pub(super) struct Retry {
    /// A group call has looked for another exit once.
    moved: bool,
    delay: Duration,
    began: Instant,
    /// When a further try has to be over, once there is one.
    until: Option<Instant>,
}

impl Retry {
    /// Waiting for this relay and for the owner's route share one clock.
    pub(super) fn new(first_wait: Option<Instant>) -> Self {
        Self {
            moved: false,
            delay: FIRST_DELAY,
            began: first_wait.unwrap_or_else(Instant::now),
            until: None,
        }
    }

    /// No further try is opened after this.
    pub(super) fn until(&self) -> Option<Instant> {
        self.until
    }

    /// Wait until the call may try again, or answer it. Dropping this future,
    /// because the caller left, ends everything.
    pub(super) async fn again(
        &mut self,
        state: &HttpState,
        target: &mut ForwardTarget<'_>,
        held: Held<'_>,
        wait: &mut Option<ExitWait>,
        refused: Refused,
    ) -> Result<NextTry, Response> {
        if let (Some(wait), Some(reason)) = (&mut *wait, refused.refusal.not_ready()) {
            return self
                .when_ready(state, target, held, wait, reason, refused.refusal)
                .await;
        }
        if state.limits.exit_group_move
            && (!crate::relay_beacon::ROLLING_UPDATE || target.group.is_some())
            && refused.unsent
            && refused.refusal.way_failed()
        {
            return self
                .past_lost_relay(state, target, held, wait, refused.refusal)
                .await;
        }
        let next = self.after_move(state, target, held, refused).await;
        if let (Some(wait), Err(response)) = (wait, &next) {
            wait.refused(response.status());
        }
        next
    }

    /// The next try of a call that waited for its slot. The slot stays held,
    /// so it does not go to a call that would be refused as well.
    async fn when_ready(
        &mut self,
        state: &HttpState,
        target: &mut ForwardTarget<'_>,
        held: Held<'_>,
        wait: &mut ExitWait,
        reason: NotReady,
        refusal: OpenRefusal,
    ) -> Result<NextTry, Response> {
        let deadline = wait.deadline();
        self.until = Some(deadline);
        wait.pause();
        let ready = (reason == NotReady::Recovery
            && self
                .move_to_another_exit(state, target, held.slot, deadline)
                .await)
            || self.until_ready(state, target, &refusal, deadline).await;
        if ready {
            wait.resume();
            match timeout_at(deadline, check_again(state, target)).await {
                Ok(Ok((authorized, route))) => {
                    return Ok(NextTry {
                        authorized,
                        route,
                        permit: held.relay,
                    });
                }
                Ok(Err(response)) => {
                    wait.refused(response.status());
                    return Err(response);
                }
                Err(_) => {}
            }
        }
        wait.end(WaitOutcome::ExitNotReady);
        Err(refusal.into_response())
    }

    /// The one try of a group's call at another exit after the way to the first
    /// one failed. The time that took counts.
    async fn past_lost_relay(
        &mut self,
        state: &HttpState,
        target: &mut ForwardTarget<'_>,
        held: Held<'_>,
        wait: &mut Option<ExitWait>,
        refusal: OpenRefusal,
    ) -> Result<NextTry, Response> {
        let deadline = wait.as_ref().map_or_else(
            || self.began + state.limits.operation_timeout,
            ExitWait::deadline,
        );
        self.until = Some(deadline);
        let mut answer = None;
        if self
            .move_to_another_exit(state, target, held.slot, deadline)
            .await
        {
            match timeout_at(deadline, check_again(state, target)).await {
                Ok(Ok((authorized, route))) => {
                    return Ok(NextTry {
                        authorized,
                        route,
                        permit: held.relay,
                    });
                }
                Ok(Err(response)) => answer = Some(response),
                Err(_) => {}
            }
        }
        let response = answer.unwrap_or_else(|| refusal.into_response());
        if let Some(wait) = wait {
            wait.refused(response.status());
        }
        Err(response)
    }

    /// Schedule the next lookup for an owner still present. The ordinary
    /// backoff can skip the end of a 250 ms admission pause. Only a typed
    /// pre-dispatch refusal on an unchanged owner gets one last attempt,
    /// leaving a permit polling interval inside the original half second.
    fn next_owner_try(
        &mut self,
        now: Instant,
        new: bool,
        refusal: &OpenRefusal,
        deadline: Instant,
    ) -> Option<Instant> {
        let delay = self.delay;
        self.delay = (delay * 2).min(LONGEST_DELAY);
        let until = if new {
            deadline
        } else {
            self.began + LONGEST_LETTING_GO
        };
        if now + delay < until {
            return Some(now + delay);
        }
        if new
            || !crate::relay_beacon::ROLLING_UPDATE
            || refusal.not_ready() != Some(NotReady::Recovery)
        {
            return None;
        }
        // Absolute, so another refusal at this instant cannot spin.
        let last = until - PERMIT_DELAY;
        (now < last).then_some(last)
    }

    /// The next try of a call whose exit is on its way to another relay, or
    /// whose way to that relay broke.
    async fn after_move(
        &mut self,
        state: &HttpState,
        target: &ForwardTarget<'_>,
        held: Held<'_>,
        refused: Refused,
    ) -> Result<NextTry, Response> {
        let Refused {
            scope,
            owner,
            refusal,
            unsent,
        } = refused;
        // A transport failure after an OPEN is ambiguous. Only a route
        // refused before dialing can enter the broken-route wait.
        let broke = owner
            .as_ref()
            .filter(|_| crate::relay_beacon::ROLLING_UPDATE && unsent && refusal.way_broke());
        let waits = broke.is_some() || refusal.while_moving();
        let Some(peer) = state.peer.as_ref().filter(|_| waits) else {
            return Err(refusal.into_response());
        };
        let place = match broke {
            Some(_) => peer.waiting_place_for_a_way(),
            None => peer.waiting_place(),
        };
        let Some(_place) = place else {
            return Err(refusal.into_response());
        };
        held.slot.relay.after_wait = None;
        drop(held.relay);
        let deadline = self.began + MAX_MOVE_WAIT;
        if crate::relay_beacon::ROLLING_UPDATE && Instant::now() >= deadline {
            return Err(refusal.into_response());
        }
        self.until = Some(deadline);
        let whereabouts = async {
            if let Some(owner) = broke {
                match peer.way_to(&owner.node_id).await {
                    WayTo::Open => {
                        peer.forget_route(scope).await;
                        return Whereabouts::Here { new: true };
                    }
                    WayTo::Gone => peer.left(owner).await,
                    WayTo::LostLately | WayTo::Lost => return Whereabouts::Unknown,
                }
            } else if let (true, Some(owner)) = (refusal.ends_owner(), &owner) {
                peer.left(owner).await;
            }
            peer.whereabouts(scope).await
        };
        let ready = async {
            match timeout_at(deadline, whereabouts).await {
                Err(_) | Ok(Whereabouts::Unknown) => false,
                Ok(Whereabouts::Away { until, mut arrival }) => {
                    let until = deadline.min(until.into());
                    let came = timeout_at(until, arrival.wait_for(|came| *came)).await;
                    matches!(came, Ok(Ok(_)))
                }
                Ok(Whereabouts::Here { new }) => {
                    let Some(at) = self.next_owner_try(Instant::now(), new, &refusal, deadline)
                    else {
                        return false;
                    };
                    tokio::time::sleep_until(at).await;
                    !crate::relay_beacon::ROLLING_UPDATE
                        || new
                        || Instant::now() < self.began + LONGEST_LETTING_GO
                }
            }
        };
        let ready = tokio::select! {
            biased;
            () = peer.stops(), if crate::relay_beacon::ROLLING_UPDATE => false,
            ready = ready => ready,
        };
        if !ready {
            return Err(refusal.into_response());
        }
        let next = async {
            if crate::relay_beacon::ROLLING_UPDATE
                && !cluster_is_ready(state)
                && !ready_again(state).await
            {
                return Err(cluster_unready_error());
            }
            let permit = relay_permit(state).await;
            let (authorized, route) = check_again(state, target).await?;
            Ok(NextTry {
                authorized,
                route,
                permit,
            })
        };
        tokio::select! {
            biased;
            () = peer.stops(), if crate::relay_beacon::ROLLING_UPDATE => Err(refusal.into_response()),
            result = timeout_at(deadline, next) => match result {
                Ok(next) => next,
                Err(_) => Err(refusal.into_response()),
            }
        }
    }

    /// A recovering exit may take long, and a lost relay's exit does not come
    /// back. Let a group call use another exit that has a free slot now. It keeps its own slot until it has the other.
    async fn move_to_another_exit(
        &mut self,
        state: &HttpState,
        target: &mut ForwardTarget<'_>,
        permit: &mut ScopedAdmissionPermit,
        deadline: Instant,
    ) -> bool {
        let (Some(group), Ok(service), false) =
            (target.group, parse_uuid(target.service), self.moved)
        else {
            return false;
        };
        self.moved = true;
        let choice = select_device(
            state,
            &target.validated.consumer,
            group,
            service,
            target.ask,
            Some(target.device_id),
            None,
        );
        let Ok(Ok(Choice::Selected(mut selection))) = timeout_at(deadline, choice).await else {
            return false;
        };
        // It still counts as a call that waited.
        selection.permit.relay.after_wait = permit.relay.after_wait.take();
        *permit = selection.permit;
        target.device_id = selection.device;
        true
    }

    /// False when the deadline comes first.
    async fn until_ready(
        &mut self,
        state: &HttpState,
        target: &ForwardTarget<'_>,
        refusal: &OpenRefusal,
        deadline: Instant,
    ) -> bool {
        if !matches!(refusal, OpenRefusal::Peer(_)) {
            let tenant = target.validated.consumer.tenant_id;
            return state
                .handle
                .http_open_ready(tenant, target.device_id, deadline)
                .await;
        }
        let delay = self.delay;
        self.delay = (delay * 2).min(LONGEST_DELAY);
        if Instant::now() + delay >= deadline {
            return false;
        }
        sleep(delay).await;
        true
    }
}

/// A relay-wide permit for a call that waited without one. Many may come at
/// once, so they do not queue ahead of new calls, and leave the last quarter
/// of the permits to those.
async fn relay_permit(state: &HttpState) -> OwnedSemaphorePermit {
    loop {
        if state.admission.available_permits() > state.limits.max_pending_operations / 4
            && let Ok(permit) = Arc::clone(&state.admission).try_acquire_owned()
        {
            return permit;
        }
        sleep(PERMIT_DELAY).await;
    }
}

/// The answer of a relay that is cut off from most others.  When that began a
/// moment ago, a caller with a verified token can wait without holding a
/// relay-wide permit. Its body stays unread.
pub(super) async fn still_unready(state: &HttpState, began: Instant) -> Option<Response> {
    let refused = cluster_unready_response(state)?;
    let place = state.peer.as_ref()?.waiting_place_for_a_way();
    let deadline = began + MAX_MOVE_WAIT;
    let ready = place.is_some() && timeout_at(deadline, ready_again(state)).await == Ok(true);
    (!ready).then_some(refused)
}

async fn ready_again(state: &HttpState) -> bool {
    let Some(peer) = &state.peer else {
        return false;
    };
    tokio::select! {
        biased;
        () = peer.stops() => false,
        ready = peer.ready_again() => ready,
    }
}

/// Everything that can have changed during the delay: this relay's place in
/// the cluster, the grant, the service, the token and the exit's owner.
async fn check_again(
    state: &HttpState,
    target: &ForwardTarget<'_>,
) -> Result<(AuthorizedForward, Result<ForwardRoute, PeerRuntimeError>), Response> {
    if let Some(response) = cluster_unready_response(state) {
        return Err(response);
    }
    let authorized = authorize_forward(state, target, None).await?;
    let scope = OwnerScope::new(authorized.grant.tenant_id, target.device_id);
    let route = owner_route(state, scope, None).await;
    Ok((authorized, route))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unchanged_owner_can_resume_before_the_last_try() {
        let began = Instant::now();
        let at = |ms| began + Duration::from_millis(ms);
        let deadline = began + MAX_MOVE_WAIT;
        for refusal in [
            OpenRefusal::Local(RelayError::OwnerNotReady),
            OpenRefusal::Peer(PeerRuntimeError::OwnerNotReady {
                retry_after_ms: OWNER_NOT_READY_RETRY_AFTER_MS,
            }),
        ] {
            let mut retry = Retry::new(Some(began));
            // Admission closes at 175 ms. The 200 ms backoff after 325 ms
            // used to give up before it reopened at 425 ms.
            let mut again = |now| retry.next_owner_try(at(now), false, &refusal, deadline);
            assert_eq!(again(175), Some(at(225)));
            assert_eq!(again(225), Some(at(325)));
            let last = again(325);
            if crate::relay_beacon::ROLLING_UPDATE {
                assert_eq!(last, Some(at(480)));
                assert!((at(425)..at(500)).contains(&last.expect("one last try")));
            } else {
                assert_eq!(last, None);
            }
            assert_eq!(again(480), None);
            assert_eq!(again(500), None);
        }
    }

    #[test]
    fn no_final_owner_try_after_other_refusals_or_a_changed_owner_deadline() {
        let began = Instant::now();
        let now = began + Duration::from_millis(325);
        let mut retry = Retry::new(Some(began));
        retry.delay = Duration::from_millis(200);
        for refusal in [
            OpenRefusal::LocalTimeout,
            OpenRefusal::Local(RelayError::DeviceOffline),
            OpenRefusal::Peer(PeerRuntimeError::Closed),
            OpenRefusal::Peer(PeerRuntimeError::Transport(PeerTransportError::Timeout)),
            OpenRefusal::Peer(PeerRuntimeError::RotationFreeze {
                retry_after_ms: 250,
            }),
        ] {
            assert_eq!(
                retry.next_owner_try(now, false, &refusal, began + MAX_MOVE_WAIT),
                None
            );
        }
        let refused = OpenRefusal::Local(RelayError::OwnerNotReady);
        let deadline = began + MAX_MOVE_WAIT;
        assert_eq!(
            retry.next_owner_try(deadline - FIRST_DELAY, true, &refused, deadline),
            None
        );
    }

    #[test]
    fn only_a_refusal_before_dispatch_allows_another_try() {
        let retry_after_ms = 250;
        let freeze = Some(NotReady::Freeze);
        let recovery = Some(NotReady::Recovery);
        for (refusal, expected) in [
            (OpenRefusal::Local(RelayError::RotationFreeze), freeze),
            (OpenRefusal::Local(RelayError::OwnerNotReady), recovery),
            (OpenRefusal::Local(RelayError::DeviceOffline), None),
            (OpenRefusal::Local(RelayError::StreamLimit), None),
            (OpenRefusal::Local(RelayError::Forbidden), None),
            (OpenRefusal::Local(RelayError::Shutdown), None),
            (OpenRefusal::LocalTimeout, None),
            (
                OpenRefusal::Peer(PeerRuntimeError::RotationFreeze { retry_after_ms }),
                freeze,
            ),
            (
                OpenRefusal::Peer(PeerRuntimeError::OwnerNotReady { retry_after_ms }),
                recovery,
            ),
            (
                OpenRefusal::Peer(PeerRuntimeError::Capacity { retry_after_ms }),
                None,
            ),
            (
                OpenRefusal::Peer(PeerRuntimeError::OwnerChanged { retry_after_ms }),
                None,
            ),
            (OpenRefusal::Peer(PeerRuntimeError::Closed), None),
            (
                OpenRefusal::Peer(PeerRuntimeError::Transport(PeerTransportError::GoAway)),
                None,
            ),
        ] {
            assert_eq!(refusal.not_ready(), expected);
        }
    }

    #[test]
    fn a_broken_route_wait_requires_an_explicit_pre_dial_refusal() {
        let absent = OpenRefusal::Peer(PeerRuntimeError::PeerAbsent {
            retry_after_ms: 250,
        });
        assert!(absent.way_broke());
        for error in [
            PeerRuntimeError::Closed,
            PeerRuntimeError::Transport(PeerTransportError::Timeout),
            PeerRuntimeError::Transport(PeerTransportError::Silent),
            PeerRuntimeError::Transport(PeerTransportError::GoAway),
            PeerRuntimeError::RemoteStatus(StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let refusal = OpenRefusal::Peer(error);
            assert!(!refusal.way_broke());
            assert!(!refusal.while_moving());
            assert!(refusal.not_ready().is_none());
        }
    }

    #[test]
    fn only_a_failed_way_lets_a_call_go_to_another_exit() {
        use PeerRuntimeError::{NotReached, Transport};
        let text = String::new;
        let retry_after_ms = 250;
        for error in [
            PeerRuntimeError::PeerAbsent { retry_after_ms },
            Transport(PeerTransportError::Timeout),
            Transport(PeerTransportError::Silent),
            Transport(PeerTransportError::Capacity),
            Transport(PeerTransportError::GoAway),
            Transport(PeerTransportError::Quic(text())),
            Transport(PeerTransportError::H3(text())),
            NotReached(PeerTransportError::Timeout),
            NotReached(PeerTransportError::Quic(text())),
            NotReached(PeerTransportError::H3(text())),
        ] {
            assert!(OpenRefusal::Peer(error).way_failed());
        }
        for error in [
            PeerRuntimeError::RemoteStatus(StatusCode::UNAUTHORIZED),
            PeerRuntimeError::RemoteStatus(StatusCode::FORBIDDEN),
            PeerRuntimeError::RemoteStatus(StatusCode::SERVICE_UNAVAILABLE),
            PeerRuntimeError::PeerIdentityMismatch,
            PeerRuntimeError::MembershipExpired,
            PeerRuntimeError::Membership(text()),
            PeerRuntimeError::Closed,
            Transport(PeerTransportError::PinsUnavailable),
            Transport(PeerTransportError::Authentication(text())),
            Transport(PeerTransportError::PolicyRejected),
            Transport(PeerTransportError::LocalIdentityRetired),
            Transport(PeerTransportError::Cancelled),
            NotReached(PeerTransportError::Authentication(text())),
        ] {
            assert!(!OpenRefusal::Peer(error).way_failed());
        }
        for refusal in [
            OpenRefusal::LocalTimeout,
            OpenRefusal::Local(RelayError::Forbidden),
            OpenRefusal::Local(RelayError::DeviceOffline),
        ] {
            assert!(!refusal.way_failed());
        }
    }
}
