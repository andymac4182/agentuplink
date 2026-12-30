//! Task row E1-14: the route refresh pass excuses a peer only when its
//! authenticated probe got no answer *and* the shared authority, read
//! successfully, holds no liveness beacon for it on consecutive passes.
//!
//! Every test drives the real mTLS/HTTP/3 probe.  The beacon store is a
//! memory catalog whose beacon reads can be made to fail or hang.
//!
//! Two kinds of unanswering peer are used.  A *stopped listener* is the
//! peer's QUIC endpoint really closed: a probe then fails with an untyped
//! QUIC error or runs into the probe deadline, so those tests can take one
//! `PEER_PROBE_TIMEOUT` per pass.
//! A *blackholed* peer is alive and holds probe streams open; after two
//! timeouts it sends GOAWAY, which is an answer and is never excused.

use super::*;
use std::collections::BTreeMap;
use tunnel_catalog::{OwnerClaim, OwnerToken};
use tunnel_cluster::{
    envelope::{Destination, HealthRequest, InternalRequest, InternalRoute, RequestEnvelope},
    membership::{
        MEMBERSHIP_SCHEMA_VERSION, MembershipCheckpoint, MembershipIssuer, MembershipPolicy,
        MembershipRecord, MembershipVerifier, PrivateEndpointPolicy, RELAY_PEER_ROLE, RelayKey,
        TrustedPublisherKey, VerifiedPeerBinding,
    },
};
use uuid::Uuid;

use crate::relay_beacon::{
    RELAY_BEACON_OPERATION_DEADLINE,
    test_support::{BeaconFault, SwitchableBeacons, liveness_for},
};
use crate::routing::OwnerRoute;

const DESTINATION_BEACON_BOOT: &str = "probe-destination-beacon-boot";

struct AbsenceFixture {
    h3: H3Fixture,
    beacons: Arc<SwitchableBeacons>,
    /// The source relay's runtime with the liveness state installed.  It
    /// shares the fixture's readiness table and peer client.
    runtime: Arc<PeerRuntime>,
}

impl AbsenceFixture {
    /// A source relay that has proven its one required route.
    async fn ready() -> Self {
        Self::with_live_peer(H3Fixture::new(ProbeMode::Runtime, 2).await).await
    }

    async fn with_live_peer(h3: H3Fixture) -> Self {
        let beacons = SwitchableBeacons::new();
        let runtime = Arc::new(
            PeerRuntime::clone(&h3.client_runtime)
                .with_relay_liveness(liveness_for(&beacons, SOURCE_NODE)),
        );
        let fixture = Self {
            h3,
            beacons,
            runtime,
        };
        fixture
            .pass()
            .await
            .expect("control: the peer answers its probe");
        assert!(fixture.h3.client_readiness.is_ready());
        assert_eq!(fixture.state(), PeerProbeState::Reachable);
        fixture
    }

    async fn pass(&self) -> Result<(), PeerRuntimeError> {
        self.runtime
            .refresh_required_routes(vec![self.h3.target.clone()])
            .await
    }

    fn state(&self) -> PeerProbeState {
        self.h3
            .client_readiness
            .route_readiness(DESTINATION_NODE)
            .map(|route| route.state)
            .expect("destination route state")
    }

    fn is_ready(&self) -> bool {
        self.h3.client_readiness.is_ready()
    }

    fn read_failures(&self) -> u64 {
        self.runtime
            .relay_liveness()
            .expect("liveness")
            .diagnostics()
            .beacon_read_failures
    }

    async fn publish_destination_beacon(&self) {
        self.beacons
            .publish(
                DESTINATION_NODE,
                DESTINATION_BEACON_BOOT,
                Duration::from_secs(60),
            )
            .await;
    }

    async fn withdraw_destination_beacon(&self) {
        self.beacons
            .withdraw(DESTINATION_NODE, DESTINATION_BEACON_BOOT)
            .await;
    }

    /// Close the peer's QUIC endpoint for good: its listener is gone.
    async fn stop_peer_listener(&mut self) {
        self.h3.cancel.cancel();
        timeout(Duration::from_secs(3), &mut self.h3.server_task)
            .await
            .expect("peer listener shutdown deadline")
            .expect("peer listener join")
            .expect("peer listener result");
    }

    /// A request on a still-pooled link reaches the fixture's empty binding
    /// table. Wait for the client to observe the close before testing a dial.
    async fn wait_for_pool_close(&self) {
        let client = self.runtime.client_for_test();
        timeout(Duration::from_secs(5), async {
            while client
                .pool_stats()
                .await
                .pooled_connections
                .iter()
                .any(|connection| !connection.closed)
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the listener closes its connections");
    }

    /// One pass against a stopped listener.  The probe must have failed
    /// without an answer the prober can type: a deadline, or the untyped
    /// QUIC error a closed or refused connection produces.
    async fn unanswered_pass(&self) {
        let result = self.pass().await;
        let error = result.expect_err("control: a stopped listener answered a probe");
        assert!(
            crate::peer_runtime::probe_failure_may_be_absence(&error),
            "control: a stopped listener's probe failure was typed as an answer: {error:?}"
        );
    }

    async fn shutdown(self) {
        self.h3.shutdown().await;
    }

    async fn shutdown_stopped(self) {
        self.h3
            .client_runtime
            .shutdown()
            .await
            .expect("client runtime shutdown");
        self.h3
            .server_runtime
            .shutdown()
            .await
            .expect("server runtime shutdown");
    }
}

/// A peer that stops answering and has no beacon is excused on the second
/// consecutive pass, not the first.  An answer from it of any kind (here the
/// GOAWAY the blackholed peer sends) ends the excuse at once, and a
/// successful probe makes the route reachable again.
#[tokio::test]
async fn e1_14_silent_peer_without_a_beacon_is_excused_after_two_passes_and_restored() {
    let fixture = AbsenceFixture::ready().await;
    fixture.h3.set_mode(ProbeMode::Blackhole);

    let first = fixture.pass().await;
    assert!(
        matches!(
            first,
            Err(PeerRuntimeError::Transport(PeerTransportError::Timeout))
        ),
        "control: the silent peer's probe timed out: {first:?}"
    );
    assert_eq!(fixture.state(), PeerProbeState::Unreachable);
    assert!(!fixture.is_ready(), "one absent pass excused the peer");

    let second = fixture.pass().await;
    assert!(
        second.is_err(),
        "an excused pass still reports the probe failure"
    );
    assert_eq!(fixture.state(), PeerProbeState::Absent);
    assert!(
        fixture.is_ready(),
        "two absent passes did not excuse the peer"
    );
    let snapshot = fixture.h3.client_readiness.snapshot();
    assert_eq!(snapshot.reachable_routes, 0);
    assert_eq!(snapshot.excused_routes, 1);
    // Nothing was proven about an excused peer: it has no admission capacity.
    assert_eq!(snapshot.capacity_ready_routes, 0);
    assert_eq!(fixture.read_failures(), 0);

    // The blackholed peer is alive and now refuses: the two probes before
    // this one hold every place of the connection.  A peer
    // that answers is not absent, whatever its beacon says.
    let third = fixture.pass().await;
    assert!(
        matches!(
            third,
            Err(PeerRuntimeError::Transport(PeerTransportError::Capacity))
        ),
        "control: the live peer refused for want of a place: {third:?}"
    );
    assert_eq!(fixture.state(), PeerProbeState::CapacityExhausted);
    assert!(!fixture.is_ready(), "an answering peer stayed excused");

    fixture.h3.set_mode(ProbeMode::Runtime);
    let started = Instant::now();
    while fixture.pass().await.is_err() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the returned peer was not probed successfully within ten seconds"
        );
        assert!(!fixture.is_ready());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(fixture.state(), PeerProbeState::Reachable);
    assert!(fixture.is_ready());
    assert_eq!(fixture.h3.client_readiness.snapshot().excused_routes, 0);
    fixture.shutdown().await;
}

/// Fail-closed control: a peer whose beacon is live is never excused while
/// unreachable.  The same peer is excused two passes after its beacon is
/// gone, never one, and is required again on the very next pass once the
/// beacon reappears.
#[tokio::test]
async fn e1_14_stopped_peer_is_excused_only_while_its_beacon_is_gone() {
    let mut fixture = AbsenceFixture::ready().await;
    fixture.publish_destination_beacon().await;
    fixture.stop_peer_listener().await;
    for pass in 0..2 {
        fixture.unanswered_pass().await;
        assert_eq!(
            fixture.state(),
            PeerProbeState::Unreachable,
            "pass {pass} excused a peer whose beacon is live"
        );
        assert!(!fixture.is_ready());
    }
    assert_eq!(fixture.read_failures(), 0, "control: the reads succeeded");

    fixture.withdraw_destination_beacon().await;
    fixture.unanswered_pass().await;
    assert_eq!(fixture.state(), PeerProbeState::Unreachable);
    assert!(!fixture.is_ready(), "one absent pass excused the peer");
    fixture.unanswered_pass().await;
    assert_eq!(fixture.state(), PeerProbeState::Absent);
    assert!(
        fixture.is_ready(),
        "a stopped peer with no beacon was not excused after two passes"
    );

    fixture.publish_destination_beacon().await;
    fixture.unanswered_pass().await;
    assert_eq!(fixture.state(), PeerProbeState::Unreachable);
    assert!(
        !fixture.is_ready(),
        "a reappearing beacon left an unreachable peer excused"
    );
    fixture.shutdown_stopped().await;
}

/// Task row M7-C262: a peer that was started again while a pass asked it is
/// asked once more, and this relay stays ready.  One whose process had
/// answered before is not: it runs, and does not answer.
#[tokio::test]
async fn m7_c262_a_peer_that_came_back_during_a_pass_is_asked_again() {
    let fixture = AbsenceFixture::ready().await;
    // One pass whose first question gets no answer; a later one would.
    let ask = async || {
        fixture.h3.set_mode(ProbeMode::Delayed);
        let asked = fixture.h3.probe_started.notified();
        let answers_again = async {
            asked.await;
            fixture.h3.set_mode(ProbeMode::Runtime);
        };
        let asked = tokio::join!(fixture.pass(), answers_again).0;
        // It lets go of the question, which holds one of its two places.
        fixture.h3.release_probe.notify_waiters();
        tokio::time::sleep(Duration::from_millis(50)).await;
        asked
    };
    let silent = async |why: &str| {
        ask().await.expect_err(why);
        assert_eq!(fixture.state(), PeerProbeState::Unreachable, "{why}");
        assert!(!fixture.is_ready(), "{why}");
    };
    // A beacon beside a peer that this relay never read one of is no sign
    // that it was started again, and one that it read before is none either.
    fixture.publish_destination_beacon().await;
    silent("no process of this peer was heard before").await;
    fixture.pass().await.expect("the peer answers");
    silent("the process that answered before").await;
    fixture.pass().await.expect("the peer answers");

    // Another process: it is asked again, and once it answered it counts as
    // heard.
    fixture.withdraw_destination_beacon().await;
    fixture
        .beacons
        .publish(
            DESTINATION_NODE,
            "its next process",
            Duration::from_secs(60),
        )
        .await;
    if !crate::relay_beacon::ROLLING_UPDATE {
        silent("a default build only probes once").await;
        fixture.shutdown().await;
        return;
    }
    ask().await.expect("the second question is answered");
    assert_eq!(fixture.state(), PeerProbeState::Reachable);
    assert!(fixture.is_ready());
    silent("the next process, heard by now").await;
    fixture.shutdown().await;
}

/// **M7-C264.** A relay that starts beside one that does not answer waits for
/// it for a moment only, where it may serve without it.  Every later pass asks
/// for as long as before.
#[tokio::test]
async fn a_starting_relay_does_not_wait_long_for_a_silent_one() {
    let after = async |tolerated: usize| {
        let long = Duration::from_secs(20);
        // The peer's port is bound, and nobody answers there.
        let parts = peer_route_parts(4, long, long).await;
        let readiness = PeerReadiness::new(1)
            .expect("readiness")
            .tolerating(tolerated);
        let readiness = Arc::new(readiness);
        let runtime = parts.client_runtime.watching(Arc::clone(&readiness));
        let mut took = Vec::new();
        for _ in 0..2 {
            let started = Instant::now();
            let targets = vec![parts.target.clone()];
            runtime
                .refresh_required_routes(targets)
                .await
                .expect_err("nobody answers");
            took.push(started.elapsed());
            let route = readiness.route_readiness(DESTINATION_NODE);
            assert_eq!(route.expect("a route").state, PeerProbeState::Unreachable);
        }
        took
    };
    let (before, now) = tokio::join!(after(0), after(1));
    let first = if crate::relay_beacon::ROLLING_UPDATE {
        Duration::from_millis(1_500)
    } else {
        Duration::from_secs(5)
    };
    for (took, expected) in before.into_iter().chain(now).zip([
        Duration::from_secs(5),
        Duration::from_secs(5),
        first,
        Duration::from_secs(5),
    ]) {
        assert!(
            took.abs_diff(expected) < Duration::from_millis(750),
            "{took:?} expected {expected:?}"
        );
    }
}

/// A failed or hung beacon read is never absence.  It is counted, bounded,
/// and contributes no confirmation.
#[tokio::test]
async fn e1_14_failed_or_hung_beacon_read_never_excuses() {
    let mut fixture = AbsenceFixture::ready().await;
    fixture.stop_peer_listener().await;

    fixture.beacons.set_reads(BeaconFault::Fail);
    fixture.unanswered_pass().await;
    assert_eq!(fixture.state(), PeerProbeState::Unreachable);
    assert!(!fixture.is_ready(), "a failed beacon read excused the peer");
    assert_eq!(fixture.read_failures(), 1);

    fixture.beacons.set_reads(BeaconFault::Hang);
    let started = Instant::now();
    fixture.unanswered_pass().await;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= RELAY_BEACON_OPERATION_DEADLINE
            && elapsed
                < PEER_PROBE_TIMEOUT + RELAY_BEACON_OPERATION_DEADLINE + Duration::from_secs(3),
        "a hung beacon read held the pass for {elapsed:?}"
    );
    assert_eq!(fixture.state(), PeerProbeState::Unreachable);
    assert!(!fixture.is_ready(), "a hung beacon read excused the peer");
    assert_eq!(fixture.read_failures(), 2);

    // The failed reads were not confirmations: two answered reads are still
    // needed, and a failed read between them restarts the count.
    fixture.beacons.set_reads(BeaconFault::None);
    fixture.unanswered_pass().await;
    assert!(!fixture.is_ready(), "failed reads counted as confirmations");
    fixture.beacons.set_reads(BeaconFault::Fail);
    fixture.unanswered_pass().await;
    assert!(!fixture.is_ready());
    fixture.beacons.set_reads(BeaconFault::None);
    fixture.unanswered_pass().await;
    assert!(
        !fixture.is_ready(),
        "a failed read between two absent reads did not restart the count"
    );
    fixture.unanswered_pass().await;
    assert!(fixture.is_ready(), "control: two consecutive absent reads");
    assert_eq!(fixture.read_failures(), 3);
    fixture.shutdown_stopped().await;
}

/// A peer that is running and refuses this relay's probe is not excused
/// while its beacon is live.
///
/// The refusal reaches the prober as an untyped HTTP/3 error (the peer
/// finishes the stream without response headers), so the prober cannot tell
/// it from a lost connection and does consult the beacon.  The beacon is
/// what keeps the route required.
#[tokio::test]
async fn e1_14_peer_that_refuses_the_probe_is_not_excused_while_its_beacon_is_live() {
    let fixture = AbsenceFixture::ready().await;
    fixture.publish_destination_beacon().await;
    // The destination no longer approves the source's certificate.
    fixture.h3.install_unapproved_server_route().await;
    let mut refusals = 0;
    for pass in 0..4 {
        let result = fixture.pass().await;
        if matches!(
            result,
            Err(PeerRuntimeError::Transport(PeerTransportError::H3(_)))
        ) {
            refusals += 1;
        }
        assert!(
            result.is_err(),
            "pass {pass}: an unapproved probe succeeded"
        );
        assert_eq!(
            fixture.state(),
            PeerProbeState::Unreachable,
            "pass {pass}: a refusing peer with a live beacon was excused"
        );
        assert!(!fixture.is_ready());
    }
    assert!(
        refusals >= 2,
        "control: fewer than two passes consulted the beacon ({refusals})"
    );
    assert_eq!(fixture.read_failures(), 0, "control: the reads succeeded");
    fixture.shutdown().await;
}

/// Exactly the unanswered transport failures are candidates.  Every typed
/// outcome in which the peer answered, a local condition, or an identity
/// failure is not.
#[test]
fn e1_14_only_unanswered_transport_failures_may_be_absence() {
    use crate::peer_runtime::probe_failure_may_be_absence as may_be_absence;
    for error in [
        PeerRuntimeError::Transport(PeerTransportError::Timeout),
        PeerRuntimeError::Transport(PeerTransportError::Quic("synthetic".to_owned())),
        PeerRuntimeError::Transport(PeerTransportError::H3("synthetic".to_owned())),
    ] {
        assert!(may_be_absence(&error), "{error:?} is not a candidate");
    }
    for error in [
        PeerRuntimeError::Transport(PeerTransportError::Capacity),
        PeerRuntimeError::Transport(PeerTransportError::Authentication("synthetic".to_owned())),
        PeerRuntimeError::Transport(PeerTransportError::PinsUnavailable),
        PeerRuntimeError::Transport(PeerTransportError::PolicyRejected),
        PeerRuntimeError::Transport(PeerTransportError::GoAway),
        PeerRuntimeError::Transport(PeerTransportError::InvalidLimits),
        PeerRuntimeError::Transport(PeerTransportError::LocalIdentityRetired),
        PeerRuntimeError::Transport(PeerTransportError::Cancelled),
        PeerRuntimeError::PeerIdentityMismatch,
        PeerRuntimeError::RemoteStatus(StatusCode::SERVICE_UNAVAILABLE),
        PeerRuntimeError::Membership("synthetic".to_owned()),
        PeerRuntimeError::InvalidEndpoint("synthetic".to_owned()),
        PeerRuntimeError::MembershipExpired,
        PeerRuntimeError::Closed,
        PeerRuntimeError::Capacity { retry_after_ms: 1 },
        PeerRuntimeError::OwnerNotReady { retry_after_ms: 1 },
    ] {
        assert!(!may_be_absence(&error), "{error:?} may be excused");
    }
}

const OPEN_DEPLOYMENT: &str = "e1-14-open-deployment";
const OPEN_PUBLISHER: &str = "e1-14-open-publisher";

/// A verified binding for the fixture's destination relay, from a signed
/// membership record generated for this test.
pub(super) fn destination_binding(target: &PeerRouteTarget) -> VerifiedPeerBinding {
    binding(DESTINATION_NODE, DESTINATION_BOOT, target)
}

pub(super) fn binding(node: &str, boot: &str, target: &PeerRouteTarget) -> VerifiedPeerBinding {
    let address: SocketAddr = target.peer_endpoint().parse().expect("endpoint");
    let endpoint_policy =
        PrivateEndpointPolicy::allowlisted(["127.0.0.1"], [target.server_name()], [address.port()])
            .expect("endpoint policy");
    let policy = MembershipPolicy::new(OPEN_DEPLOYMENT, TEST_OPEN_INCARNATION, endpoint_policy)
        .expect("membership policy");
    let (issuer, _) = MembershipIssuer::generate(OPEN_PUBLISHER).expect("issuer");
    let trusted = TrustedPublisherKey::new(OPEN_PUBLISHER, issuer.public_key().expect("key"))
        .expect("trusted key");
    let mut verifier = MembershipVerifier::new(policy, [trusted]).expect("verifier");
    let now = Utc::now();
    let window = chrono::Duration::seconds(50);
    let checkpoint = MembershipCheckpoint {
        schema_version: MEMBERSHIP_SCHEMA_VERSION,
        deployment_id: OPEN_DEPLOYMENT.to_owned(),
        deployment_incarnation: TEST_OPEN_INCARNATION.to_owned(),
        checkpoint_version: 1,
        nonce: "e1-14-open-nonce".to_owned(),
        minimum_versions: BTreeMap::from([(node.to_owned(), 1)]),
        issued_at: now - chrono::Duration::seconds(1),
        not_before: now - chrono::Duration::seconds(1),
        expires_at: now + window,
    };
    let checkpoint = issuer
        .sign_checkpoint_bytes(checkpoint)
        .expect("checkpoint");
    verifier
        .verify_checkpoint(&checkpoint, "e1-14-open-nonce", now)
        .expect("checkpoint verification");
    let spki = target.approved_spki_sha256()[0].clone();
    let record = MembershipRecord {
        schema_version: MEMBERSHIP_SCHEMA_VERSION,
        deployment_id: OPEN_DEPLOYMENT.to_owned(),
        deployment_incarnation: TEST_OPEN_INCARNATION.to_owned(),
        node_id: node.to_owned(),
        record_version: 1,
        roles: vec![RELAY_PEER_ROLE.to_owned()],
        peer_endpoint: target.peer_endpoint().to_owned(),
        server_name: target.server_name().to_owned(),
        keys: vec![RelayKey {
            key_id: "e1-14-open-key".to_owned(),
            spki_sha256: spki.clone(),
            not_before: now - chrono::Duration::seconds(1),
            expires_at: now + window,
            revoked: false,
        }],
        issued_at: now - chrono::Duration::seconds(1),
        not_before: now - chrono::Duration::seconds(1),
        expires_at: now + window,
    };
    let signed = issuer.sign_membership_bytes(record).expect("record");
    verifier
        .verify_membership(&signed, now)
        .expect("record verification")
        .bind_peer(node, boot, &spki, now)
        .expect("peer binding")
}

const TEST_OPEN_INCARNATION: &str = "e1-14-open-incarnation";

pub(super) fn open_owner_token() -> OwnerToken {
    OwnerToken {
        deployment_incarnation: TEST_OPEN_INCARNATION.to_owned(),
        tenant_id: Uuid::from_u128(0xe114_0000_0000_0000_0000_0000_0000_0001),
        device_id: Uuid::from_u128(0xe114_0000_0000_0000_0000_0000_0000_0002),
        node_id: DESTINATION_NODE.to_owned(),
        boot_id: DESTINATION_BOOT.to_owned(),
        session_id: "e1-14-open-session".to_owned(),
        epoch: 1,
    }
}

/// One owner-routed request from the source relay to the destination, as
/// the consumer paths issue it.  Returns the outcome and how long it took.
async fn open_to_destination(
    fixture: &AbsenceFixture,
    binding: &VerifiedPeerBinding,
    label: &str,
) -> (Result<(), PeerRuntimeError>, Duration) {
    let route = OwnerRoute::Remote {
        owner: OwnerClaim {
            token: open_owner_token(),
            lease_expires_at: Utc::now() + chrono::Duration::seconds(60),
        },
        peer: Some(binding.clone()),
    };
    let envelope = RequestEnvelope::new(
        InternalRoute::Health,
        label,
        tunnel_cluster::envelope::PeerIdentity::new(SOURCE_NODE, SOURCE_BOOT),
        Destination::new(
            open_owner_token(),
            Uuid::from_u128(0xe114_0000_0000_0000_0000_0000_0000_0003),
        ),
        2_000,
        Some(2_000),
        InternalRequest::Health(HealthRequest {
            check_id: label.to_owned(),
        }),
    );
    let started = Instant::now();
    let result = fixture.runtime.open(&route, envelope).await.map(drop);
    (result, started.elapsed())
}

/// An owner-routed request toward an excused peer is answered at once with
/// the typed not-dispatched outcome and without a dial; a route in any other
/// state is dialled; and once the peer has returned and one pass has probed
/// it, requests are dialled again.
#[tokio::test]
async fn e1_14_open_toward_an_excused_peer_fails_at_once_and_resumes_after_its_return() {
    let fixture = AbsenceFixture::ready().await;
    let binding = destination_binding(&fixture.h3.target);

    // Control: a reachable route is dialled.  The fixture's binding provider
    // holds no owner bindings, so the open ends, after the connection is
    // made, at the post-handshake binding lookup.  What matters is that it
    // got past the point where an excused route is refused.
    let (reachable, _) = open_to_destination(&fixture, &binding, "e1-14-reachable").await;
    assert!(
        !matches!(reachable, Err(PeerRuntimeError::PeerAbsent { .. })),
        "a reachable route was refused as absent"
    );
    let dialled = format!("{reachable:?}");

    fixture.h3.set_mode(ProbeMode::Blackhole);
    assert!(fixture.pass().await.is_err());
    // One confirmation: unreachable, and this relay is unready, so the open
    // is refused by the readiness gate exactly as before E1-14.
    let (unready, _) = open_to_destination(&fixture, &binding, "e1-14-unready").await;
    assert!(
        matches!(unready, Err(PeerRuntimeError::Membership(_))),
        "an unready relay did not refuse the open as before: {unready:?}"
    );
    assert!(fixture.pass().await.is_err());
    assert_eq!(fixture.state(), PeerProbeState::Absent);
    assert!(
        fixture.is_ready(),
        "control: excused, so this relay is ready"
    );

    // Excused and ready: answered at once, typed, nothing dialled.
    for attempt in 0..3 {
        let (absent, elapsed) = open_to_destination(&fixture, &binding, "e1-14-absent").await;
        assert!(
            matches!(
                absent,
                Err(PeerRuntimeError::PeerAbsent {
                    retry_after_ms: ABSENT_PEER_RETRY_AFTER_MS
                })
            ),
            "attempt {attempt}: an excused route answered {absent:?}"
        );
        assert!(
            elapsed < Duration::from_millis(250),
            "attempt {attempt}: an excused route took {elapsed:?} to refuse"
        );
    }
    // The refusal is not evidence about the peer: the excuse and this
    // relay's readiness are untouched.
    assert_eq!(fixture.state(), PeerProbeState::Absent);
    assert!(fixture.is_ready());

    // The peer returns.  Until a pass has probed it the route is still
    // refused; after the first successful pass requests are dialled again.
    fixture.h3.set_mode(ProbeMode::Runtime);
    let (still_absent, _) = open_to_destination(&fixture, &binding, "e1-14-returned").await;
    assert!(
        matches!(still_absent, Err(PeerRuntimeError::PeerAbsent { .. })),
        "the open path, not the refresh pass, noticed the peer's return: {still_absent:?}"
    );
    let started = Instant::now();
    while fixture.pass().await.is_err() {
        assert!(started.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(fixture.state(), PeerProbeState::Reachable);
    let (resumed, _) = open_to_destination(&fixture, &binding, "e1-14-resumed").await;
    assert_eq!(
        format!("{resumed:?}"),
        dialled,
        "after the peer's return and one pass the request was not dialled as before"
    );
    fixture.shutdown().await;
}

/// Without a connection nothing was sent, and the caller is told so. The route
/// is withdrawn all the same.
#[tokio::test]
async fn a_request_that_finds_nobody_was_not_sent() {
    let mut fixture = AbsenceFixture::ready().await;
    let binding = destination_binding(&fixture.h3.target);
    fixture.stop_peer_listener().await;
    fixture.wait_for_pool_close().await;
    let (nobody, _) = open_to_destination(&fixture, &binding, "nobody").await;
    assert!(
        matches!(nobody, Err(PeerRuntimeError::NotReached(_))),
        "{nobody:?}"
    );
    assert_eq!(fixture.state(), PeerProbeState::Unreachable);
    fixture.shutdown_stopped().await;
}

/// E1-33: a stopped listener whose relay announced its departure is excused
/// on the first pass, through the real probe and the real refresh pass, when
/// the marker names the boot whose beacon this relay read while the peer
/// answered.  A marker beside a live beacon excuses nothing.
#[tokio::test]
async fn e1_33_a_departed_peer_is_excused_on_the_first_pass() {
    let mut fixture = AbsenceFixture::ready().await;
    fixture.publish_destination_beacon().await;
    // An answered pass reads the running boot's beacon.
    fixture.pass().await.expect("control: the peer answers");
    // A stale marker from an earlier boot, while the relay runs.
    fixture
        .beacons
        .depart(DESTINATION_NODE, "earlier-boot", Duration::from_secs(60))
        .await;
    fixture.stop_peer_listener().await;
    fixture.unanswered_pass().await;
    assert_eq!(fixture.state(), PeerProbeState::Unreachable);
    assert!(
        !fixture.is_ready(),
        "a marker beside a live beacon excused the peer"
    );
    // The running boot's own departure: marker written, beacon deleted.
    fixture
        .beacons
        .depart(
            DESTINATION_NODE,
            DESTINATION_BEACON_BOOT,
            Duration::from_secs(60),
        )
        .await;
    fixture.unanswered_pass().await;
    assert_eq!(fixture.state(), PeerProbeState::Absent);
    assert!(
        fixture.is_ready(),
        "a departed peer was not excused at once"
    );
    let snapshot = fixture.h3.client_readiness.snapshot();
    assert_eq!(snapshot.excused_routes, 1);
    assert_eq!(snapshot.excused_by_departure_routes, 1);
    assert_eq!(snapshot.reachable_routes, 0);
    let diagnostics = fixture
        .runtime
        .relay_liveness()
        .expect("liveness")
        .diagnostics();
    assert_eq!(diagnostics.peer_departures_observed, 1);
    assert_eq!(diagnostics.beacon_read_failures, 0);
    fixture.shutdown_stopped().await;
}

/// MPATH-07: a request that finds a stopped peer settles its departure at
/// once, so this relay does not refuse every caller until its next refresh
/// pass.  Only the marker of the boot last seen running does that, and a live
/// beacon never does.
#[tokio::test]
async fn mpath07_a_failed_request_excuses_a_peer_that_announced_its_stop() {
    let cases = [
        (Some(DESTINATION_BEACON_BOOT), true, true),
        (Some("predecessor-boot"), true, false),
        (Some("predecessor-boot"), false, false),
        (None, true, false),
        (None, false, false),
    ];
    let cases = cases.map(|(marker, beacon_gone, excused)| async move {
        // These five peers initialize together. Allow the live controls
        // a full probe budget. Only the stopped listener should fail.
        let h3 = H3Fixture::new_with_limits(
            ProbeMode::Runtime,
            2,
            PEER_PROBE_TIMEOUT,
            PEER_PROBE_TIMEOUT * 2,
        )
        .await;
        let mut fixture = AbsenceFixture::with_live_peer(h3).await;
        fixture.publish_destination_beacon().await;
        fixture.pass().await.expect("control: the peer answers");
        let binding = destination_binding(&fixture.h3.target);
        if beacon_gone {
            fixture.withdraw_destination_beacon().await;
        }
        if let Some(boot) = marker {
            fixture
                .beacons
                .depart(DESTINATION_NODE, boot, Duration::from_secs(60))
                .await;
        }
        fixture.stop_peer_listener().await;
        fixture.wait_for_pool_close().await;
        let label = format!("{marker:?} {beacon_gone}");
        // One concurrent wave must discover the failure. A silent UDP port
        // can consume the client's entire handshake timeout before it does.
        let handshake = fixture.runtime.client_for_test().limits().handshake_timeout;
        let calls = (0..8).map(|_| open_to_destination(&fixture, &binding, "mpath07"));
        let results = timeout(
            handshake + Duration::from_secs(2),
            futures_util::future::join_all(calls),
        )
        .await
        .unwrap_or_else(|_| panic!("{label}: calls did not settle after the dial deadline"));
        assert!(results.iter().all(|(result, _)| result.is_err()), "{label}");
        assert!(
            results.iter().any(|(result, _)| {
                matches!(
                    result,
                    Err(PeerRuntimeError::Transport(_) | PeerRuntimeError::NotReached(_))
                )
            }),
            "{label}: no failure on the wire: {results:?}"
        );
        let waited = timeout(Duration::from_secs(2), async {
            while !(fixture.is_ready() && fixture.state() == PeerProbeState::Absent) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        assert_eq!(waited.is_ok(), excused, "{label}");
        let observed = fixture.runtime.relay_liveness().expect("liveness");
        assert_eq!(
            observed.diagnostics().peer_departures_observed,
            u64::from(excused),
            "{label}"
        );
        if excused {
            assert_eq!(fixture.state(), PeerProbeState::Absent);
            assert!(matches!(
                open_to_destination(&fixture, &binding, "mpath07-after")
                    .await
                    .0,
                Err(PeerRuntimeError::PeerAbsent { .. })
            ));
        } else {
            // Nor did it count as one of the two confirming passes.
            assert_eq!(fixture.state(), PeerProbeState::Unreachable, "{label}");
            if beacon_gone {
                fixture.unanswered_pass().await;
                assert_eq!(fixture.state(), PeerProbeState::Unreachable, "{label}");
                fixture.unanswered_pass().await;
                assert_eq!(fixture.state(), PeerProbeState::Absent, "{label}");
            }
        }
        fixture.shutdown_stopped().await;
    });
    futures_util::future::join_all(cases).await;
}

/// E1-33: a marker left by a boot this relay did not see running excuses
/// nothing by itself.  Here the survivor read boot B's beacon; the marker is
/// boot A's (B's predecessor), and B, which is up but has no beacon at this
/// instant and whose listener does not answer, is held to the two
/// confirmations.  The same holds when no boot was ever read.
#[tokio::test]
async fn e1_33_a_predecessors_marker_does_not_excuse_the_boot_last_seen() {
    for observed in [true, false] {
        let mut fixture = AbsenceFixture::ready().await;
        if observed {
            fixture.publish_destination_beacon().await;
            fixture.pass().await.expect("control: the peer answers");
            fixture.withdraw_destination_beacon().await;
        }
        fixture
            .beacons
            .depart(
                DESTINATION_NODE,
                "predecessor-boot",
                Duration::from_secs(60),
            )
            .await;
        fixture.stop_peer_listener().await;
        fixture.unanswered_pass().await;
        assert_eq!(fixture.state(), PeerProbeState::Unreachable);
        assert!(
            !fixture.is_ready(),
            "a predecessor's marker excused the peer on one pass (observed={observed})"
        );
        assert_eq!(
            fixture
                .runtime
                .relay_liveness()
                .expect("liveness")
                .diagnostics()
                .peer_departures_observed,
            0
        );
        // The documented bound still applies: the second pass excuses, and
        // not as a departure.
        fixture.unanswered_pass().await;
        assert_eq!(fixture.state(), PeerProbeState::Absent);
        let snapshot = fixture.h3.client_readiness.snapshot();
        assert_eq!(snapshot.excused_routes, 1);
        assert_eq!(snapshot.excused_by_departure_routes, 0);
        fixture.shutdown_stopped().await;
    }
}

/// E1-33 review: a slow authority must not delay a reachable result.  The
/// boot identifier of an answering peer's beacon is read after every probe
/// result of the pass has been recorded, so a hung read costs the pass one
/// read deadline and costs readiness nothing.  The boot-match rule is kept:
/// once the read works again the boot is recorded and a marker naming it
/// excuses on one pass (the test above covers the mismatch).
#[tokio::test]
async fn e1_33_a_hung_boot_read_does_not_delay_a_reachable_result() {
    let fixture = AbsenceFixture::ready().await;
    fixture.publish_destination_beacon().await;
    // Withdraw the proof (and the capacity observation with it), then put
    // the capacity back: only the route's probe result is missing.
    fixture.runtime.withdraw_peer_readiness().await;
    fixture.runtime.set_peer_capacity(2).await;
    assert!(!fixture.is_ready(), "control: the proof was withdrawn");
    fixture.beacons.set_reads(BeaconFault::Hang);
    let failures = fixture.read_failures();

    let started = Instant::now();
    let runtime = Arc::clone(&fixture.runtime);
    let target = fixture.h3.target.clone();
    let pass = tokio::spawn(async move { runtime.refresh_required_routes(vec![target]).await });
    while !fixture.is_ready() {
        assert!(
            started.elapsed() < RELAY_BEACON_OPERATION_DEADLINE / 2,
            "the reachable result waited for the hung beacon read"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(fixture.state(), PeerProbeState::Reachable);
    assert!(
        !pass.is_finished(),
        "control: the boot read had not hung when the route became ready"
    );
    pass.await
        .expect("pass join")
        .expect("an answered probe is a successful pass whatever the boot read does");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= RELAY_BEACON_OPERATION_DEADLINE
            && elapsed < RELAY_BEACON_OPERATION_DEADLINE + Duration::from_secs(2),
        "the hung boot read held the pass for {elapsed:?}"
    );
    assert_eq!(fixture.read_failures(), failures + 1);
    assert!(fixture.is_ready());

    // The rule itself is unchanged: with the read working, the boot is
    // recorded and its own marker excuses on the first unanswered pass.
    fixture.beacons.set_reads(BeaconFault::None);
    fixture.pass().await.expect("control: the peer answers");
    let mut fixture = fixture;
    fixture.withdraw_destination_beacon().await;
    fixture
        .beacons
        .depart(
            DESTINATION_NODE,
            DESTINATION_BEACON_BOOT,
            Duration::from_secs(60),
        )
        .await;
    fixture.stop_peer_listener().await;
    fixture.unanswered_pass().await;
    assert_eq!(fixture.state(), PeerProbeState::Absent);
    assert_eq!(
        fixture
            .h3
            .client_readiness
            .snapshot()
            .excused_by_departure_routes,
        1
    );
    fixture.shutdown_stopped().await;
}

/// **M7-C225.** A full link is no lost relay, and a lost one is not full.
#[test]
fn only_what_the_peer_did_not_answer_makes_it_unreachable() {
    use crate::peer_runtime::says_nothing_of_peer;
    assert!(says_nothing_of_peer(&PeerTransportError::Capacity, false));
    assert!(says_nothing_of_peer(&PeerTransportError::Capacity, true));
    assert!(says_nothing_of_peer(&PeerTransportError::Timeout, true));
    for (error, connected) in [
        (PeerTransportError::Timeout, false),
        (PeerTransportError::Silent, true),
        (PeerTransportError::GoAway, true),
        (PeerTransportError::Quic("lost".to_owned()), true),
    ] {
        assert!(!says_nothing_of_peer(&error, connected), "{error:?}");
    }
}
