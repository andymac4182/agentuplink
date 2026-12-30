use std::{collections::HashMap, error::Error, net::SocketAddr, sync::Arc, time::Duration};

use futures_util::stream::{self, StreamExt};
use http::{Request, Response};
use tokio::time::{Instant as TokioInstant, timeout_at};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{PeerDestination, PeerServerStream, PeerTransportError, TlsIdentity};
use uuid::Uuid;

use super::peer_readiness::{
    AbsenceChange, DepartureLook, MAX_CONCURRENT_PEER_PROBES, PEER_PROBE_TIMEOUT, PeerProbeState,
    PeerReadiness, PeerReadinessRevision, PeerRouteTarget, ProbeFailure,
    RETURNED_PEER_PROBE_TIMEOUT,
};
use super::types::{HEALTH_PATH, peer_readiness_error};
use super::{PeerRuntime, PeerRuntimeError};
use crate::even_out::{LOAD_HEADER, LOOK, LoadSample, RelayLoad};
use crate::relay_beacon::{PeerBeaconObservation, RelayLiveness};

/// Only a successful, authenticated probe ending at empty EOF can
/// contribute a load sample. Publish both fields in one route-table change.
struct ProbeAnswer {
    observed_spki: String,
    load: Option<LoadSample>,
}

/// Whether a failed route probe leaves open that the peer process is gone
/// (task row E1-14).
///
/// Only a probe that ended without a typed answer from the peer qualifies:
/// its deadline elapsed, or the QUIC or HTTP/3 layer failed.  Everything in
/// which the peer, or this relay, positively answered is excluded and can
/// never lead to an excuse, whatever the beacon says:
///
/// - `Capacity` is a transport bound, recorded as capacity exhaustion.
/// - `Authentication` and [`PeerRuntimeError::PeerIdentityMismatch`]: a
///   peer completed the handshake with a role, node or key the signed route
///   does not approve.  It is present, not absent.
/// - `GoAway`, a non-success status and an unexpected body: the peer
///   answered.
/// - `PinsUnavailable`, `Cancelled`, `LocalIdentityRetired` and an invalid
///   endpoint are conditions of this relay, not of the peer.
///
/// The untyped QUIC and HTTP/3 failures are included because that is how a
/// closed, refused or idle-timed-out connection to a stopped peer surfaces.
/// They are also how two failures of a *running* peer surface, which this
/// function therefore cannot tell apart: a handshake that failed below the
/// pin check (for example a certificate outside the peer CA), and a peer
/// that refuses the probe by finishing the stream without response headers.
/// Neither can produce an excuse by itself.  The running peer keeps its
/// beacon, and the beacon must be absent on consecutive passes.
pub fn probe_failure_may_be_absence(error: &PeerRuntimeError) -> bool {
    matches!(
        error,
        PeerRuntimeError::Transport(
            PeerTransportError::Timeout
                | PeerTransportError::Silent
                | PeerTransportError::Quic(_)
                | PeerTransportError::H3(_)
        ) | PeerRuntimeError::NotReached(_)
    )
}

/// When a lost route is probed again: first, and from the start of one probe
/// to the next.
const LOST_ROUTE_FIRST_RETRY: Duration = Duration::from_millis(100);
const LOST_ROUTE_RETRY: Duration = Duration::from_secs(1);
/// How long such a probe may take. A handshake whose first packets were lost
/// waits longer and longer to send them again, so a new one finds out sooner
/// that the link works. A far or busy peer needs longer than that: every
/// fourth probe gets the whole [`PEER_PROBE_TIMEOUT`].
const LOST_ROUTE_PATIENCE: Duration = Duration::from_millis(1500);
const LOST_ROUTE_PATIENT_EVERY: u32 = 4;
/// How long a relay that starts asks each peer before it may serve without
/// it, where unreachable peers are tolerated (task row M7-C264).  It goes on
/// asking as for any lost route.
const FIRST_PROBE_PATIENCE: Duration = LOST_ROUTE_PATIENCE;

/// Say that a peer whose route was in `state` answers.
fn log_answer_again(state: Option<PeerProbeState>, target: &PeerRouteTarget) {
    match state {
        Some(PeerProbeState::Absent) => tracing::info!(
            node_id = %target.node_id(),
            "excused peer answered its probe again; its route is proven and routable"
        ),
        Some(PeerProbeState::Unreachable) => tracing::info!(
            node_id = %target.node_id(),
            "the link to a relay peer works again"
        ),
        _ => {}
    }
}

fn log_lost_route(target: &PeerRouteTarget, error: &(dyn Error + Sync)) {
    // The outer error says only that the transport failed.
    let error = error
        .source()
        .map_or_else(|| error.to_string(), ToString::to_string);
    tracing::warn!(
        node_id = %target.node_id(),
        %error,
        "the link to a relay peer does not work"
    );
}

/// Whether a request failed for want of room on this side, `connected` or not.
/// A relay that refuses unreachable peers their requests (M7-C225) would else
/// refuse a busy one until the next probe.  A deadline that ends on an open
/// link was spent waiting for a stream; a peer that is gone closes its link.
pub fn says_nothing_of_peer(error: &PeerTransportError, connected: bool) -> bool {
    match error {
        PeerTransportError::Capacity => true,
        PeerTransportError::Timeout => connected,
        _ => false,
    }
}

/// The pauses before each read of a [`look_for_departure`].
const DEPARTURE_LOOK_PAUSES: [Duration; 6] = [
    Duration::ZERO,
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(200),
    Duration::from_millis(400),
    Duration::from_millis(800),
];

/// Withdraw a route on which a request just failed, and look at once whether
/// its relay announced an ordered stop (task row MPATH-07).  The log names the
/// peer once (M7-C241).
///
/// The withdrawal comes first and does not wait.  Every relay that sent a
/// stopping one a last request lost its own readiness here, and refused all
/// its callers until its next refresh pass, up to five seconds later plus
/// that pass's probe.
pub async fn withdraw_failed_route(
    readiness: &Arc<PeerReadiness>,
    liveness: Option<&Arc<RelayLiveness>>,
    target: &PeerRouteTarget,
    error: &PeerRuntimeError,
) {
    // A peer that says goodbye and has announced its stop is gone as well.
    let may_have_stopped = probe_failure_may_be_absence(error)
        || matches!(
            error,
            PeerRuntimeError::Transport(PeerTransportError::GoAway)
        );
    let was_reachable = match liveness.filter(|_| may_have_stopped) {
        Some(liveness) => {
            let (table, liveness) = (Arc::clone(readiness), Arc::clone(liveness));
            let look = |look| look_for_departure(table, liveness, look);
            readiness.withdraw_and_look(target, look).await
        }
        None => readiness.mark_route_unreachable(target).await,
    };
    if was_reachable {
        log_lost_route(target, error);
    }
}

/// Read a withdrawn peer's presence until its departure marker excuses the
/// route, under the rules of a pass: no beacon, and a marker that names the
/// boot whose beacon was last read beside an answered probe.  Anything else
/// leaves the route as withdrawn as it is.
///
/// A relay of a release before MPATH-07 closes its connections shortly before
/// it writes its marker, so one read can come too early.  A look at a killed
/// relay takes 1.55 s of pauses and six reads, each of at most
/// `RELAY_BEACON_OPERATION_DEADLINE`.  While requests go on failing there,
/// another begins 200 ms after it.  Each peer has one look at a time, and news
/// of the peer makes room for a new one at once.
async fn look_for_departure(
    readiness: Arc<PeerReadiness>,
    liveness: Arc<RelayLiveness>,
    mut look: DepartureLook,
) {
    for pause in DEPARTURE_LOOK_PAUSES {
        tokio::time::sleep(pause).await;
        if !readiness.renew_departure_look(&mut look) {
            break;
        }
        let presence = liveness.observe_peer_presence(look.node_id()).await;
        // Present only without a beacon beside the marker.
        let Some(boot) = presence.departed_boot else {
            continue;
        };
        if matches!(
            readiness.record_departure_of_withdrawn(&look, &boot).await,
            Ok(true)
        ) {
            liveness.note_peer_departure_excuse();
            tracing::warn!(
                node_id = %look.node_id(),
                excused_by = "departure",
                "a request found a peer that announced its stop; its route is excused from readiness and is not routable"
            );
            return;
        }
    }
    // Requests that fail right after this one do not each start another.
    tokio::time::sleep(DEPARTURE_LOOK_PAUSES[3]).await;
}

impl PeerRuntime {
    pub(super) async fn withdraw_route(
        &self,
        readiness: &Arc<PeerReadiness>,
        target: &PeerRouteTarget,
        error: &PeerRuntimeError,
    ) {
        withdraw_failed_route(readiness, self.liveness.as_ref(), target, error).await;
    }

    /// Replace the required route set from current verified membership and
    /// probe it with bounded authenticated mTLS connections.  A failure is
    /// retained in readiness even when this method returns the first typed
    /// error, so health and public admission fail closed together.
    pub async fn refresh_required_routes(
        &self,
        targets: Vec<PeerRouteTarget>,
    ) -> Result<(), PeerRuntimeError> {
        let Some(readiness) = self.readiness.clone() else {
            return Err(PeerRuntimeError::Membership(
                "peer readiness is not configured".to_owned(),
            ));
        };
        let revision = readiness
            .replace_required_routes_with_revision(targets.clone())
            .await
            .map_err(peer_readiness_error)?;

        let tolerant = readiness.tolerates_unreachable();
        let heard = &readiness;
        let mut probes = stream::iter(targets.into_iter().map(|target| async move {
            let first = heard
                .route_readiness(target.node_id())
                .is_some_and(|route| route.state == PeerProbeState::Pending);
            let patience = if crate::relay_beacon::ROLLING_UPDATE && tolerant && first {
                FIRST_PROBE_PATIENCE
            } else {
                PEER_PROBE_TIMEOUT
            };
            let expires_at = TokioInstant::now() + patience;
            let mut opening = false;
            let mut result = self
                .probe_route_until(&target, expires_at, &mut opening)
                .await;
            // Only a probe that got no answer from the peer asks the shared
            // authority whether the peer process is still alive (E1-14).
            // The read rides the probe's bounded concurrency and has its own
            // deadline; it is evidence for this pass alone.
            //
            // An answered probe reads nothing here: its result must not wait
            // for the authority.  The boot identifier of an answering peer's
            // beacon is read once per pass, after every result is recorded.
            //
            // Neither does one that waited for a stream of a link that is
            // open, where unreachable peers are tolerated: the wait was for
            // this relay's own room, and a missing beacon must not make a
            // peer that is there an absent one.
            let waited_for_room =
                |opening: bool, result: &Result<ProbeAnswer, PeerRuntimeError>| {
                    opening
                        && tolerant
                        && matches!(
                            result,
                            Err(PeerRuntimeError::Transport(PeerTransportError::Timeout))
                        )
                };
            let mut full = waited_for_room(opening, &result);
            let presence = match (&result, &self.liveness) {
                (Err(error), Some(liveness)) if !full && probe_failure_may_be_absence(error) => {
                    Some(liveness.observe_peer_presence(target.node_id()).await)
                }
                _ => None,
            };
            // The beacon of another process than the one that answered this
            // relay last: the peer was started again, perhaps while it was
            // being asked, so no answer to that says nothing about it.  Ask
            // it once, and record what comes of that instead (M7-C262).
            if crate::relay_beacon::ROLLING_UPDATE
                && presence
                    .as_ref()
                    .and_then(|presence| presence.beacon_boot.as_deref())
                    .is_some_and(|boot_id| heard.is_successor_boot(&target, boot_id))
            {
                let expires_at = TokioInstant::now() + RETURNED_PEER_PROBE_TIMEOUT;
                opening = false;
                result = self
                    .probe_route_until(&target, expires_at, &mut opening)
                    .await;
                full = waited_for_room(opening, &result);
            }
            (target, result, full, presence)
        }))
        .buffer_unordered(MAX_CONCURRENT_PEER_PROBES);
        let mut first_error = None;
        let mut answered = Vec::new();
        while let Some((target, result, full, presence)) = probes.next().await {
            let beacon = presence.as_ref().map(|presence| presence.state);
            match result {
                Ok(answer) => {
                    // Record which approved key proved the route, so a later
                    // record that only changes *other* keys of this peer
                    // keeps the proof instead of dropping readiness (M8-C30).
                    let state = readiness
                        .route_readiness(target.node_id())
                        .map(|route| route.state);
                    let published = readiness
                        .record_probe_with_load_at(
                            revision,
                            &target,
                            &answer.observed_spki,
                            answer.load,
                        )
                        .await
                        .map_err(peer_readiness_error)?;
                    if published {
                        log_answer_again(state, &target);
                    }
                    if published {
                        answered.push(target);
                    }
                    // A successful health stream proves one slot for this
                    // route only; stale results are deliberately ignored.
                }
                Err(error) => {
                    // A deadline that ends while the probe still waits for a
                    // stream says that this link is full, not that the peer
                    // is gone.  A link whose peer is gone ends by itself.
                    let probe_state = if full
                        || matches!(
                            &error,
                            PeerRuntimeError::Transport(PeerTransportError::Capacity)
                        ) {
                        PeerProbeState::CapacityExhausted
                    } else {
                        PeerProbeState::Unreachable
                    };
                    let state = readiness
                        .route_readiness(target.node_id())
                        .map(|route| route.state);
                    // One that announced its stop is named below.
                    if state == Some(PeerProbeState::Reachable)
                        && probe_state == PeerProbeState::Unreachable
                        && beacon != Some(PeerBeaconObservation::Departed)
                    {
                        log_lost_route(&target, &error);
                    }
                    // Keep the publication fence: an older refresh must not
                    // overwrite a newer route revision.  Its transport
                    // outcome still belongs to this caller, though.  Dropping
                    // a stale Capacity error here turns an overlapping
                    // refresh into a false Ok(()) and hides the real probe
                    // failure from readiness reconciliation.
                    let failure = match beacon {
                        // No answer, no beacon, and the peer's own
                        // graceful-departure marker in the same read: the
                        // route is excused on this pass (E1-33).
                        Some(PeerBeaconObservation::Departed) => ProbeFailure::Departed(
                            presence
                                .as_ref()
                                .and_then(|presence| presence.departed_boot.as_deref())
                                .unwrap_or_default(),
                        ),
                        // The probe got no answer and the authority, read
                        // successfully just now, holds no beacon for the
                        // peer.  The table counts the confirmations; the
                        // route is excused only after consecutive passes.
                        Some(PeerBeaconObservation::Absent) => ProbeFailure::Absent,
                        // Capacity, an answer from the peer, a live beacon
                        // (the peer is running, so the fault is here or on
                        // the path) and a failed beacon read all fail closed.
                        _ => ProbeFailure::Other(probe_state),
                    };
                    let absence = readiness
                        .record_probe_failure(revision, &target, failure)
                        .await
                        .map_err(peer_readiness_error)?;
                    match absence {
                        Some(AbsenceChange::Began { by_departure }) => {
                            if by_departure && let Some(liveness) = &self.liveness {
                                liveness.note_peer_departure_excuse();
                            }
                            tracing::warn!(
                                node_id = %target.node_id(),
                                excused_by = if by_departure {
                                    "departure"
                                } else {
                                    "confirmations"
                                },
                                "required peer is unreachable and has no liveness beacon; its route is excused from readiness and is not routable"
                            );
                        }
                        Some(AbsenceChange::Ended) => tracing::warn!(
                            node_id = %target.node_id(),
                            "required peer is unreachable but no longer confirmed absent; its route is required again"
                        ),
                        None => {}
                    }
                    first_error.get_or_insert(error);
                }
            }
        }
        drop(probes);
        // E1-33: a later departure marker excuses a route at once only if it
        // names the boot whose beacon was read beside an answered probe.
        // Those reads run here, together and after every probe result of the
        // pass is published, so a slow authority costs the pass one read
        // deadline and delays no reachable result.  A failed read records
        // nothing: the route keeps the boot an earlier pass saw, or none,
        // and a marker then excuses only through the confirmations.
        if let Some(liveness) = &self.liveness {
            let mut boots = stream::iter(answered.into_iter().map(|target| async move {
                let presence = liveness.observe_peer_presence(target.node_id()).await;
                (target, presence.beacon_boot)
            }))
            .buffer_unordered(MAX_CONCURRENT_PEER_PROBES);
            while let Some((target, boot_id)) = boots.next().await {
                if let Some(boot_id) = boot_id {
                    readiness
                        .record_beacon_boot_at(revision, &target, &boot_id)
                        .await
                        .map_err(peer_readiness_error)?;
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Probe every lost route again at once and then about each second, until
    /// `shutdown` (task row M7-C242).
    ///
    /// The refresh pass comes every five seconds and waits for its slowest
    /// probe. A route that was lost for a moment would stay out of use for that
    /// long, and a relay that tolerates no lost route would refuse everything.
    /// Only an answer is recorded here. What a failure means, and when a peer
    /// counts as absent, stays with the pass.
    pub async fn retry_lost_routes(self: Arc<Self>, shutdown: CancellationToken) {
        let Some(readiness) = self.readiness.clone() else {
            return;
        };
        let mut changes = readiness.route_changes();
        let mut retries = tokio::task::JoinSet::new();
        // When each lost route is due; `None` while its probe is under way.
        let mut due: HashMap<String, (Option<TokioInstant>, u32)> = HashMap::new();
        // One that answers and is lost again is not probed more often.
        let mut tried: HashMap<String, TokioInstant> = HashMap::new();
        loop {
            let (revision, lost) = readiness.lost_routes();
            due.retain(|node, _| lost.iter().any(|target| target.node_id() == node));
            let now = TokioInstant::now();
            for target in lost {
                let node = target.node_id();
                let (at, probes) = due.entry(node.to_owned()).or_insert_with(|| {
                    let again = tried.get(node).map(|tried| *tried + LOST_ROUTE_RETRY);
                    let first = (now + LOST_ROUTE_FIRST_RETRY).max(again.unwrap_or(now));
                    (Some(first), 0)
                });
                if at.is_some_and(|at| at <= now) {
                    *at = None;
                    *probes = probes.wrapping_add(1);
                    let patience = if probes.is_multiple_of(LOST_ROUTE_PATIENT_EVERY) {
                        PEER_PROBE_TIMEOUT
                    } else {
                        LOST_ROUTE_PATIENCE
                    };
                    tried.insert(node.to_owned(), now);
                    let runtime = Arc::clone(&self);
                    retries.spawn(async move {
                        runtime
                            .retry_lost_route(revision, &target, now + patience)
                            .await;
                        target.node_id().to_owned()
                    });
                }
            }
            let next = due.values().filter_map(|(at, _)| *at).min();
            tokio::select! {
                () = shutdown.cancelled() => return,
                changed = changes.changed() => if changed.is_err() {
                    return;
                },
                Some(probed) = retries.join_next() => {
                    if let Ok(node) = probed
                        && let Some((at, _)) = due.get_mut(&node)
                    {
                        // Not all at once after a relay restarts.
                        let part = f64::from(Uuid::new_v4().as_bytes()[0]) / 512.0;
                        let started = tried.get(&node).copied().unwrap_or(now);
                        *at = Some(started + LOST_ROUTE_RETRY.mul_f64(0.75 + part));
                    }
                }
                () = async {
                    match next {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => {}
            }
        }
    }

    async fn retry_lost_route(
        &self,
        revision: PeerReadinessRevision,
        target: &PeerRouteTarget,
        expires_at: TokioInstant,
    ) {
        let Some(readiness) = &self.readiness else {
            return;
        };
        let probe = self.probe_route_until(target, expires_at, &mut false).await;
        let Ok(answer) = probe else {
            return;
        };
        let state = readiness
            .route_readiness(target.node_id())
            .map(|route| route.state);
        let published = readiness
            .record_probe_with_load_at(revision, target, &answer.observed_spki, answer.load)
            .await;
        if published == Ok(true) {
            log_answer_again(state, target);
        }
    }

    /// Probe one route within `deadline`, returning the approved SPKI digest
    /// the peer proved.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn probe_route_with_deadline(
        &self,
        target: &PeerRouteTarget,
        deadline: Duration,
    ) -> Result<String, PeerRuntimeError> {
        let expires_at = TokioInstant::now() + deadline;
        // A failed health stream is reachability evidence, not authority to
        // cancel unrelated admitted requests on its pooled connection.
        // QUIC closure and explicit identity/pin invalidation still retire
        // unusable connections through their existing lifecycle paths.
        self.probe_route_until(target, expires_at, &mut false)
            .await
            .map(|answer| answer.observed_spki)
    }

    /// Probe one route and return the approved SPKI digest the peer proved.
    /// `opening` is left set by a probe that got no stream on its connection.
    async fn probe_route_until(
        &self,
        target: &PeerRouteTarget,
        expires_at: TokioInstant,
        opening: &mut bool,
    ) -> Result<ProbeAnswer, PeerRuntimeError> {
        let address = target
            .peer_endpoint()
            .parse::<SocketAddr>()
            .map_err(|error| PeerRuntimeError::InvalidEndpoint(error.to_string()))?;
        // Local rotation can retire a checked-out link before stream
        // admission. Select its successor at most once, within the original
        // deadline and under the same signed route. Never repeat a dispatch.
        let mut reselected = false;
        let (mut stream, observed_spki) = loop {
            *opening = false;
            // Share the request pool and admission budget for this signed peer.
            // Several distinct peers may have the same TLS server name.
            let destination =
                PeerDestination::new(address, target.server_name()).with_peer_id(target.node_id());
            let connection = timeout_at(expires_at, self.client.connect_past_silence(destination))
                .await
                .map_err(|_| PeerRuntimeError::Transport(PeerTransportError::Timeout))??;
            let identity = connection.peer_identity();
            let observed_spki = identity.spki_sha256().to_hex();
            if !identity.role().is_peer()
                || identity.role_id() != target.node_id()
                || !target
                    .approved_spki_sha256()
                    .iter()
                    .any(|pin| pin == &observed_spki)
            {
                let _ = timeout_at(expires_at, connection.shutdown()).await;
                return Err(PeerRuntimeError::PeerIdentityMismatch);
            }
            // A cached QUIC connection is not itself a reachability proof.  Open
            // the reserved authenticated health route so HTTP/3 stream capacity,
            // request dispatch, and the response path are exercised as one
            // bounded round trip.  The probe carries no application payload.
            let request = Request::builder()
                .method(http::Method::GET)
                .uri(format!("https://{}{HEALTH_PATH}", target.server_name()))
                .body(())
                .map_err(|_| PeerRuntimeError::Closed)?;
            *opening = true;
            match connection
                .open_if_current(request, expires_at, None)
                .await?
            {
                Some(stream) => break (stream, observed_spki),
                None if !reselected => reselected = true,
                None => return Err(PeerTransportError::GoAway.into()),
            }
        };
        *opening = false;
        timeout_at(expires_at, stream.finish())
            .await
            .map_err(|_| PeerRuntimeError::Transport(PeerTransportError::Timeout))??;
        let response = timeout_at(expires_at, stream.recv_response())
            .await
            .map_err(|_| PeerRuntimeError::Transport(PeerTransportError::Timeout))??;
        if !response.status().is_success() {
            return Err(PeerRuntimeError::RemoteStatus(response.status()));
        }
        let mut loads = response.headers().get_all(LOAD_HEADER).iter();
        let load = loads
            .next()
            .and_then(RelayLoad::from_header)
            .filter(|_| loads.next().is_none())
            .map(|value| (value, std::time::Instant::now()));
        match timeout_at(expires_at, stream.recv_chunk())
            .await
            .map_err(|_| PeerRuntimeError::Transport(PeerTransportError::Timeout))??
        {
            None => Ok(ProbeAnswer {
                observed_spki,
                load,
            }),
            Some(_) => {
                // A readiness probe has no application body.  Stop at the
                // first unexpected chunk rather than draining an unbounded or
                // periodically-fed response body.
                stream.cancel();
                Err(PeerRuntimeError::Closed)
            }
        }
    }

    pub async fn accept_probe(
        &self,
        identity: TlsIdentity,
        request: Request<()>,
        stream: PeerServerStream,
    ) -> Result<(), PeerRuntimeError> {
        tokio::time::timeout(
            PEER_PROBE_TIMEOUT,
            self.accept_probe_until(identity, request, stream),
        )
        .await
        .map_err(|_| PeerRuntimeError::Transport(PeerTransportError::Timeout))?
    }

    async fn accept_probe_until(
        &self,
        identity: TlsIdentity,
        request: Request<()>,
        stream: PeerServerStream,
    ) -> Result<(), PeerRuntimeError> {
        // Probe admission deliberately does not consult this relay's own
        // cluster readiness. `GET /internal/v1/health` is "Authenticated
        // version/readiness metadata, bounded response": a route whose purpose
        // is to report readiness cannot require the responder to already be
        // ready. Requiring it makes the two relays' readiness mutually
        // dependent, so a relay booting next to a flapping peer can never
        // converge, and it makes "peer starting" indistinguishable from "peer
        // unreachable" to the prober.
        //
        // Every fail-closed check still applies: the transport has already
        // completed mTLS against the approved pin set, and the caller must be
        // an authenticated relay-role certificate whose node identifier and
        // SPKI digest match one of the currently verified signed route
        // targets. The exchange allocates one bounded stream, carries no
        // application payload, and grants no owner, ticket, or dispatch state,
        // so it is not a way to bypass admission.
        if !identity.role().is_peer()
            || self.readiness.as_ref().is_none_or(|readiness| {
                !readiness.accepts_probe(identity.role_id(), &identity.spki_sha256().to_hex())
            })
        {
            return Err(PeerRuntimeError::Membership(
                "peer probe admission rejected".to_owned(),
            ));
        }
        if request.method() != http::Method::GET
            || request.uri().path() != HEALTH_PATH
            || request.uri().query().is_some()
        {
            return Err(PeerRuntimeError::Closed);
        }
        let (mut send, mut recv) = stream.split();
        match recv.recv_chunk().await? {
            None => {}
            Some(_) => {
                recv.cancel();
                send.cancel();
                return Err(PeerRuntimeError::Closed);
            }
        }
        let mut response = Response::new(());
        if let Some(((load, sampled), period)) = *self.load.borrow()
            && sampled.elapsed() <= 2 * LOOK
            && self.ready_for_load()
            && self
                .readiness
                .as_ref()
                .is_some_and(|it| it.ready_period() == period)
        {
            response.headers_mut().insert(LOAD_HEADER, load.header());
        }
        send.send_response(response).await?;
        send.finish().await.map_err(Into::into)
    }
}
