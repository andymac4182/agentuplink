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
//! sent, and only until the deadline of its wait. Nothing has read its body.
//! Before each try the relay reads the grant and the owner again.
//!
//! Any call is tried again, for two seconds at most, while its exit moves from
//! one relay to another (task row M7-C238).  The new relay has the claim a few
//! milliseconds before it can take a call.

use tokio::time::{Instant, sleep, timeout_at};

use super::super::exit_node_group::select_device;
use super::*;

/// The delays between two tries at another relay's exit. An ingress gets no
/// signal when the owner is ready again. The delay doubles up to the owner's
/// own retry hint.
const FIRST_DELAY: Duration = Duration::from_millis(50);
const LONGEST_DELAY: Duration = Duration::from_millis(OWNER_NOT_READY_RETRY_AFTER_MS);

/// A call that its owner took.
pub(super) enum Opened {
    Local {
        registration: Box<HttpStreamRegistration>,
        opening: HttpOpening,
    },
    Remote {
        admission: Box<RemoteConsumerAdmission>,
        request_id: String,
        aggregate: Arc<HopAggregate>,
        /// Both relays agreed on BODY_ZSTD records for this hop.
        body_zstd: bool,
    },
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
    /// The exit has no usable data connection now.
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
    fn while_moving(&self) -> bool {
        matches!(
            self,
            Self::Local(RelayError::OwnerNotReady | RelayError::DeviceOffline)
                | Self::Peer(
                    PeerRuntimeError::OwnerNotReady { .. } | PeerRuntimeError::OwnerChanged { .. }
                )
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
    let ask_body_zstd = prepared.export.body_zstd && state.limits.http_body_zstd;
    let open = open_remote_http_admission(
        &peer,
        &route,
        service_id,
        bearer_token,
        request_id.clone(),
        fault.diagnostic(),
        ask_body_zstd,
    );
    match timeout(state.limits.operation_timeout, open).await {
        Ok(Ok((admission, body_zstd))) => {
            fault.mark(PeerOpenDiagnosticStage::Body);
            state.handle.http_forward_diagnostics().body_zstd().hop(
                HopOutcome::at_ingress(ask_body_zstd, body_zstd),
                &request_id,
            );
            Ok(Opened::Remote {
                admission: Box::new(admission),
                request_id,
                aggregate,
                body_zstd: ask_body_zstd && body_zstd == PeerBodyZstd::V1,
            })
        }
        Ok(Err(error)) => {
            state.handle.record_peer_fault(&fault, &error);
            Err(OpenRefusal::Peer(error))
        }
        Err(_) => {
            state
                .handle
                .record_peer_fault_tuple(&fault, fault.stage(), PeerFaultCause::Deadline);
            Err(OpenRefusal::Peer(PeerRuntimeError::Closed))
        }
    }
}

/// The call as it was checked again for its next try.
pub(super) struct NextTry {
    pub(super) authorized: AuthorizedForward,
    pub(super) route: ForwardRoute,
}

/// The further tries of one call that waited for its slot.
pub(super) struct Retry {
    /// A group call has looked for another exit once.
    moved: bool,
    delay: Duration,
}

impl Default for Retry {
    fn default() -> Self {
        Self {
            moved: false,
            delay: FIRST_DELAY,
        }
    }
}

impl Retry {
    /// Wait until the call may try again, or answer it. `permit` stays held,
    /// so its slot does not go to a call that would be refused as well.
    /// Dropping this future, because the caller left, ends everything.
    pub(super) async fn again(
        &mut self,
        state: &HttpState,
        target: &mut ForwardTarget<'_>,
        permit: &mut ScopedAdmissionPermit,
        wait: &mut ExitWait,
        refusal: OpenRefusal,
    ) -> Result<NextTry, Response> {
        let Some(reason) = refusal.not_ready() else {
            let response = refusal.into_response();
            wait.refused(response.status());
            return Err(response);
        };
        let deadline = wait.deadline();
        wait.pause();
        let ready = (reason == NotReady::Recovery
            && self
                .move_to_another_exit(state, target, permit, deadline)
                .await)
            || self.until_ready(state, target, &refusal, deadline).await;
        if ready {
            wait.resume();
            match timeout_at(deadline, check_again(state, target)).await {
                Ok(Ok(next)) => return Ok(next),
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

    /// The next try of a call whose exit is on its way to another relay.
    pub(super) async fn after_move(
        &mut self,
        state: &HttpState,
        target: &ForwardTarget<'_>,
        scope: OwnerScope,
        refusal: OpenRefusal,
    ) -> Result<NextTry, Response> {
        let until = match &state.peer {
            Some(peer) if refusal.while_moving() => peer.moved_until(scope).await,
            _ => None,
        };
        let delay = self.delay;
        if until.is_none_or(|until| Instant::now() + delay >= until.into()) {
            return Err(refusal.into_response());
        }
        self.delay = (delay * 2).min(LONGEST_DELAY);
        sleep(delay).await;
        check_again(state, target).await
    }

    /// A recovering exit may take long. Let a group call use another exit
    /// that has a free slot now. It keeps its own slot until it has the other.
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
            target.workload,
            Some(target.device_id),
            None,
        );
        let Ok(Ok(Choice::Selected(mut selection))) = timeout_at(deadline, choice).await else {
            return false;
        };
        // It still counts as a call that waited.
        selection.permit.after_wait = permit.after_wait.take();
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

/// Everything that can have changed during the delay: this relay's place in
/// the cluster, the grant, the service, the token and the exit's owner.
async fn check_again(state: &HttpState, target: &ForwardTarget<'_>) -> Result<NextTry, Response> {
    if let Some(response) = cluster_unready_response(state) {
        return Err(response);
    }
    let authorized = authorize_forward(state, target, None).await?;
    let route = match state.peer.clone() {
        None => None,
        Some(peer) => {
            let scope = OwnerScope::new(authorized.grant.tenant_id, target.device_id);
            let route = super::super::consumer_route(state, &peer, scope).await;
            Some((peer, route.map_err(peer_failure_response)?))
        }
    };
    Ok(NextTry { authorized, route })
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
