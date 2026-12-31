use super::authority::ParsedAuthorityEndpoint;
use super::*;
use chrono::Duration as ChronoDuration;
use tunnel_cluster::membership::PrivateEndpointPolicy;

#[tokio::test(start_paused = true)]
async fn a_late_membership_save_is_joined_and_still_fails_the_pass() {
    let (release, blocked) = tokio::sync::oneshot::channel();
    let (completed, mut finished) = tokio::sync::oneshot::channel();
    let mut pass = std::pin::pin!(Shared::save_with_deadline(move |_| {
        blocked.blocking_recv().expect("release the simulated save");
        completed.send(()).expect("completion observer");
        Ok(())
    }));
    // Start the blocking task and poll the timeout through expiry before
    // allowing the writer to report success. No wall-clock sleeps.
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(pass.as_mut().poll(&mut cx).is_pending());
    tokio::time::advance(MAX_MEMBERSHIP_PERSISTENCE_TIMEOUT + Duration::from_millis(1)).await;
    assert!(pass.as_mut().poll(&mut cx).is_pending());
    release.send(()).expect("writer still waiting");
    assert!(matches!(
        pass.await,
        Err(MembershipRuntimeError::PersistenceTimeout)
    ));
    finished
        .try_recv()
        .expect("writer completed before pass returned");
}

fn rebind_check() -> RebindCheck {
    RebindCheck {
        previous_version: 3,
        current_version: Some(4),
        binding_changed: false,
        trust_deadline_shrank: false,
        deadline_expired: false,
    }
}

/// M7-C80: every clause of the re-bind guard fails closed on its own.
#[test]
fn every_rebind_clause_fails_closed_on_its_own() {
    assert!(
        rebind_permitted(rebind_check()),
        "control: a clean re-sign re-binds"
    );
    let mut equal = rebind_check();
    equal.current_version = Some(3);
    assert!(rebind_permitted(equal), "the same version still re-binds");
    type Mutation = fn(&mut RebindCheck);
    let cases: [(&str, Mutation); 5] = [
        ("a lower version", |c| c.current_version = Some(2)),
        ("a missing record", |c| c.current_version = None),
        ("a changed binding", |c| c.binding_changed = true),
        ("a shrunk boundary", |c| c.trust_deadline_shrank = true),
        ("a passed deadline", |c| c.deadline_expired = true),
    ];
    for (name, mutate) in cases {
        let mut check = rebind_check();
        mutate(&mut check);
        assert!(!rebind_permitted(check), "M7-C80: {name} was re-bound");
    }
}

/// M7-C80: a renewal never moves a deadline earlier, and an unchanged
/// signed boundary keeps the deadline it was first converted to.
#[test]
fn a_renewed_deadline_is_never_earlier_and_unchanged_boundaries_keep_theirs() {
    let base = Instant::now();
    let previous = base + Duration::from_secs(10);
    let earlier = base + Duration::from_secs(9);
    let later = base + Duration::from_secs(20);
    assert_eq!(
        renewed_deadline(previous, true, Some(earlier), later),
        previous,
        "M7-C80: a renewal moved the deadline earlier than it already was"
    );
    assert_eq!(renewed_deadline(previous, true, None, earlier), previous);
    assert_eq!(renewed_deadline(previous, true, Some(later), later), later);
    assert_eq!(
        renewed_deadline(previous, true, Some(later + Duration::from_secs(1)), later),
        later,
        "the peer boundary still bounds the renewal"
    );
    assert_eq!(
        renewed_deadline(previous, false, Some(later), later),
        previous,
        "an unchanged boundary keeps its first conversion"
    );
}

#[test]
fn request_rejects_invalid_nonce() {
    let request = CheckpointRequest {
        deployment_id: "deployment".into(),
        deployment_incarnation: "incarnation".into(),
        nonce: "short".into(),
    };
    assert_eq!(
        request.validate(),
        Err(CheckpointAuthorityError::InvalidRequest)
    );
}

#[test]
fn local_spki_pin_is_bounded_and_lower_case() {
    let policy = PrivateEndpointPolicy::private_ip_only();
    let config = MembershipRuntimeConfig::new(
        "deployment",
        "incarnation",
        "relay-a",
        "fresh-boot",
        policy,
        Duration::from_secs(60),
        Duration::from_secs(20),
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(1),
    )
    .expect("runtime config");
    assert!(
        config
            .clone()
            .with_local_spki_sha256("A".repeat(64))
            .is_err()
    );
    assert!(config.with_local_spki_sha256("a".repeat(64)).is_ok());
}

#[test]
fn endpoint_requires_https_and_rejects_credentials() {
    assert_eq!(
        ParsedAuthorityEndpoint::parse("http://authority.example/checkpoint"),
        Err(CheckpointAuthorityError::InvalidEndpoint)
    );
    assert_eq!(
        ParsedAuthorityEndpoint::parse(concat!(
            "https://user",
            ":pass@authority.example/checkpoint"
        )),
        Err(CheckpointAuthorityError::InvalidEndpoint)
    );
}

#[test]
fn endpoint_normalizes_bracketed_ipv6_for_connect_and_sni() {
    let endpoint =
        ParsedAuthorityEndpoint::parse("https://[::1]:9443/checkpoint").expect("endpoint");
    assert_eq!(endpoint.host, "::1");
    assert_eq!(endpoint.port, 9_443);
    assert_eq!(endpoint.request_target(), "/checkpoint");
}

#[test]
fn monotonic_deadline_never_extends_from_receipt_time() {
    let wall = Utc::now();
    let monotonic = Instant::now();
    let deadline = monotonic_deadline(wall, monotonic, wall + ChronoDuration::seconds(10));
    assert!(deadline <= monotonic + Duration::from_secs(10));
}

struct TestCheckpointAuthority;

impl CheckpointAuthority for TestCheckpointAuthority {
    fn fetch_checkpoint<'a>(
        &'a self,
        _request: CheckpointRequest,
    ) -> MembershipFuture<'a, Result<CheckpointResponse, CheckpointAuthorityError>> {
        Box::pin(async { Err(CheckpointAuthorityError::Cancelled) })
    }
}

fn dispatcher_test_runtime() -> Arc<MembershipRuntime> {
    let config = MembershipRuntimeConfig::new(
        "dispatcher-deployment",
        "dispatcher-incarnation",
        "relay-a",
        "boot-a",
        PrivateEndpointPolicy::private_ip_only(),
        Duration::from_secs(60),
        Duration::from_secs(20),
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(1),
    )
    .expect("dispatcher runtime config");
    MembershipRuntime::with_source(
        Arc::new(StaticMembershipSource::new(Vec::new()).expect("empty test source")),
        Arc::new(TestCheckpointAuthority),
        config,
        [TrustedPublisherKey::new("dispatcher-publisher", [0x11; 32])
            .expect("dispatcher publisher")],
    )
    .expect("dispatcher runtime")
}

#[test]
fn invalidation_dispatcher_keeps_first_trust_expiry_reason() {
    let identity = PeerIdentity::new("peer-a", "boot-a", "test-spki");
    let edge = AdmissionEdge::live(CancellationToken::new());
    let cancellation = PeerAdmissionCancellation {
        edge: edge.clone(),
        expires_at: None,
    };

    dispatch_invalidations(vec![Invalidation {
        identity: identity.clone(),
        edge: edge.clone(),
        callback: None,
        reason: PeerInvalidationReason::TrustExpired,
    }]);
    assert!(cancellation.is_cancelled());
    assert_eq!(
        cancellation.reason(),
        Some(PeerInvalidationReason::TrustExpired)
    );

    dispatch_invalidations(vec![Invalidation {
        identity,
        edge,
        callback: None,
        reason: PeerInvalidationReason::MembershipChanged,
    }]);
    assert_eq!(
        cancellation.reason(),
        Some(PeerInvalidationReason::TrustExpired)
    );
}

/// A mutator is answered only after the snapshot that reflects it is
/// published, so the caller's next read sees its own write; and nothing
/// is admitted, and nothing reads as Ready, before a pass has verified
/// signed evidence.
#[tokio::test]
async fn a_mutator_is_answered_after_its_snapshot_is_published() {
    let runtime = dispatcher_test_runtime();
    assert_eq!(runtime.readiness(), MembershipReadiness::Starting);

    let bounds = SurrenderBounds {
        local_record_below_minimum: Duration::from_secs(3),
        prolonged_unready: Duration::from_secs(7),
    };
    runtime.set_surrender_bounds(bounds).await;
    assert_eq!(runtime.surrender_bounds(), bounds);

    let refused = runtime
        .admit_peer(PeerIdentity::new("peer-a", "boot-a", "test-spki"))
        .await;
    assert!(matches!(refused, Err(MembershipRuntimeError::NotReady)));

    // The test authority refuses every fetch: the pass fails closed and
    // the reply follows the published unready state.
    let failed = runtime.reconcile_once().await;
    assert!(matches!(failed, Err(MembershipRuntimeError::Authority(_))));
    assert_eq!(
        runtime.readiness(),
        MembershipReadiness::Unready(MembershipUnreadyReason::UnknownAuthority)
    );
    assert_eq!(runtime.snapshot().active_peer_count, 0);
    assert_eq!(runtime.surrender_bounds(), bounds);
}

/// The anti-rollback fences are restored by the owning task and are in
/// the published state when the caller is answered; a fence is never
/// lowered by a later restore.
#[tokio::test]
async fn restored_version_fences_are_published_and_never_lowered() {
    let runtime = dispatcher_test_runtime();
    let mut fences = runtime.version_state();
    fences.checkpoint_version = Some(9);
    runtime
        .restore_version_state(fences.clone())
        .await
        .expect("a higher fence is restored");
    assert_eq!(runtime.version_state(), fences);

    let mut lower = fences.clone();
    lower.checkpoint_version = Some(3);
    let _ = runtime.restore_version_state(lower).await;
    assert_eq!(
        runtime.version_state().checkpoint_version,
        Some(9),
        "a restore lowered the checkpoint version fence"
    );
}

/// The readiness the owning task last published, without the read-time
/// expiry the public readers apply on top of it.
fn latched(runtime: &MembershipRuntime) -> MembershipReadiness {
    runtime.published().readiness.clone()
}

fn live_invalidation(
    peer: &str,
    callback: Option<PeerInvalidationCallback>,
) -> (PeerAdmissionCancellation, Invalidation) {
    let edge = AdmissionEdge::live(CancellationToken::new());
    (
        PeerAdmissionCancellation {
            edge: edge.clone(),
            expires_at: None,
        },
        Invalidation {
            identity: PeerIdentity::new(peer, "boot-a", "test-spki"),
            edge,
            callback,
            reason: PeerInvalidationReason::MembershipRevoked,
        },
    )
}

/// A `Ready` conclusion for `owner`, verified against a copy of its
/// verifier as it is now.
fn ready_conclusion(owner: &MembershipOwner) -> PassOutput {
    let now = Utc::now();
    PassOutput {
        conclusion: PassConclusion::Ready(Box::new(ReadyInstall {
            verifier: MembershipVerifier::clone(&owner.state.verifier),
            checkpoint: VerifiedCheckpoint {
                version: 1,
                expires_at: now + ChronoDuration::seconds(60),
                verified_at: now,
            },
            trust: TrustWindow {
                expires_at: now + ChronoDuration::seconds(60),
                deadline: Instant::now() + Duration::from_secs(60),
            },
            records_received_wall: now,
            records_received_mono: Instant::now(),
        })),
        notes: PassNotes {
            last_persisted: None,
            local_gap: None,
            publisher_outage: false,
        },
    }
}

const EVIDENCE_DEPLOYMENT: &str = "evidence-deployment";
const EVIDENCE_INCARNATION: &str = "evidence-incarnation";
const EVIDENCE_NODE: &str = "relay-a";
const SERVED_SPKI: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SUCCESSOR_SPKI: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// A runtime serving `SERVED_SPKI`, and a copy of its verifier that has
/// verified a fresh synthetic checkpoint and this node's record.  The
/// record approves `SUCCESSOR_SPKI` only, so a pass over this evidence
/// concludes `MissingLocalKey` while the successor is approved.
fn evidence_runtime() -> (Arc<MembershipRuntime>, MembershipVerifier) {
    evidence_runtime_for(&[(EVIDENCE_NODE, SUCCESSOR_SPKI)])
}

fn evidence_runtime_for(nodes: &[(&str, &str)]) -> (Arc<MembershipRuntime>, MembershipVerifier) {
    evidence_runtime_with_overlap(nodes, None)
}

const OVERLAP_SPKI: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn evidence_runtime_with_overlap(
    nodes: &[(&str, &str)],
    peer_expiry: Option<DateTime<Utc>>,
) -> (Arc<MembershipRuntime>, MembershipVerifier) {
    use tunnel_cluster::membership::{
        MEMBERSHIP_SCHEMA_VERSION, MembershipCheckpoint, MembershipIssuer, MembershipRecord,
        RELAY_PEER_ROLE, RelayKey,
    };

    let (issuer, _private_key) =
        MembershipIssuer::generate("evidence-publisher").expect("synthetic issuer");
    let config = MembershipRuntimeConfig::new(
        EVIDENCE_DEPLOYMENT,
        EVIDENCE_INCARNATION,
        EVIDENCE_NODE,
        "boot-a",
        PrivateEndpointPolicy::private_ip_only(),
        Duration::from_secs(60),
        Duration::from_secs(20),
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(1),
    )
    .expect("evidence runtime config")
    .with_local_spki_sha256(SERVED_SPKI)
    .expect("synthetic served SPKI");
    let runtime = MembershipRuntime::with_source(
        Arc::new(StaticMembershipSource::new(Vec::new()).expect("empty test source")),
        Arc::new(TestCheckpointAuthority),
        config,
        [TrustedPublisherKey::new(
            "evidence-publisher",
            issuer.public_key().expect("issuer public key"),
        )
        .expect("evidence publisher")],
    )
    .expect("evidence runtime");

    let now = Utc::now();
    let not_before = now - ChronoDuration::seconds(1);
    let expires_at = now + ChronoDuration::seconds(30);
    let checkpoint = issuer
        .sign_checkpoint_bytes(MembershipCheckpoint {
            schema_version: MEMBERSHIP_SCHEMA_VERSION,
            deployment_id: EVIDENCE_DEPLOYMENT.to_owned(),
            deployment_incarnation: EVIDENCE_INCARNATION.to_owned(),
            checkpoint_version: 1,
            nonce: "evidence-nonce-0001".to_owned(),
            minimum_versions: nodes
                .iter()
                .map(|&(node, _)| (node.to_owned(), 1))
                .collect(),
            issued_at: not_before,
            not_before,
            expires_at,
        })
        .expect("synthetic signed checkpoint");
    let mut verifier = MembershipVerifier::clone(&runtime.published().verifier);
    verifier
        .verify_checkpoint(&checkpoint, "evidence-nonce-0001", now)
        .expect("the synthetic checkpoint verifies");
    for (index, &(node, pin)) in nodes.iter().enumerate() {
        let mut keys = vec![RelayKey {
            key_id: "relay-key-2".to_owned(),
            spki_sha256: pin.to_owned(),
            not_before,
            expires_at,
            revoked: false,
        }];
        if node != EVIDENCE_NODE
            && let Some(expiry) = peer_expiry
        {
            keys[0].expires_at = expiry;
            keys.push(RelayKey {
                key_id: "relay-key-3".to_owned(),
                spki_sha256: OVERLAP_SPKI.to_owned(),
                not_before,
                expires_at,
                revoked: false,
            });
        }
        let record = issuer
            .sign_membership_bytes(MembershipRecord {
                schema_version: MEMBERSHIP_SCHEMA_VERSION,
                deployment_id: EVIDENCE_DEPLOYMENT.to_owned(),
                deployment_incarnation: EVIDENCE_INCARNATION.to_owned(),
                node_id: node.to_owned(),
                record_version: 1,
                roles: vec![RELAY_PEER_ROLE.to_owned()],
                peer_endpoint: format!("10.0.0.{}:8443", index + 1),
                server_name: format!("10.0.0.{}", index + 1),
                keys,
                issued_at: not_before,
                not_before,
                expires_at,
            })
            .expect("synthetic signed membership");
        verifier
            .verify_membership(&record, now)
            .expect("the synthetic record verifies");
    }
    (runtime, verifier)
}

fn pass_notes() -> PassNotes {
    PassNotes {
        last_persisted: None,
        local_gap: None,
        publisher_outage: false,
    }
}

fn evidence_checkpoint() -> VerifiedCheckpoint {
    let now = Utc::now();
    VerifiedCheckpoint {
        version: 1,
        expires_at: now + ChronoDuration::seconds(30),
        verified_at: now,
    }
}

/// A `Ready` conclusion over `verifier` whose trust window is still open
/// on the wall clock and has `deadline` as its monotonic end.
fn ready_over(verifier: &MembershipVerifier, deadline: Instant) -> PassOutput {
    let now = Utc::now();
    PassOutput {
        conclusion: PassConclusion::Ready(Box::new(ReadyInstall {
            verifier: verifier.clone(),
            checkpoint: evidence_checkpoint(),
            trust: TrustWindow {
                expires_at: now + ChronoDuration::seconds(30),
                deadline,
            },
            records_received_wall: now,
            records_received_mono: Instant::now(),
        })),
        notes: pass_notes(),
    }
}

#[tokio::test]
async fn only_a_ready_fresh_checkpoint_proves_a_group_owner_is_outside_the_directory() {
    use crate::PeerBindingProvider as _;

    let (runtime, verifier) =
        evidence_runtime_for(&[(EVIDENCE_NODE, SERVED_SPKI), ("relay-b", SUCCESSOR_SPKI)]);
    let mut owner = MembershipOwner::new(&runtime.shared);
    let absent = || runtime.outside_directory("previous-relay");
    assert!(!absent(), "no checkpoint yet");
    let deadline = Instant::now() + Duration::from_secs(10);
    owner.conclude_pass(ready_over(&verifier, deadline));
    assert!(absent());
    assert!(!runtime.outside_directory("relay-b"));
    assert!(!runtime.outside_directory(EVIDENCE_NODE));

    owner.conclude_pass(missing_local_key_over(&verifier));
    assert!(!absent(), "unready with a retained checkpoint");
    owner.conclude_pass(ready_over(&verifier, Instant::now()));
    assert!(!absent(), "trust deadline passed");
}

/// What a pass that verified everything and found the served key
/// unapproved by this node's own record concludes.
fn missing_local_key_over(verifier: &MembershipVerifier) -> PassOutput {
    PassOutput {
        conclusion: PassConclusion::Unready(
            Box::new(UnreadyInstall {
                verifier: verifier.clone(),
                reason: MembershipUnreadyReason::MissingLocalKey,
                checkpoint: evidence_checkpoint(),
                invalidation_reason: PeerInvalidationReason::MembershipRevoked,
            }),
            MembershipRuntimeError::PeerRejected,
        ),
        notes: pass_notes(),
    }
}

/// M6-C276 (1): the trust window of an earlier `Ready` pass lapsing must
/// not replace the `MissingLocalKey` a later pass concluded.  Before the
/// fix a read past the window answered `CheckpointExpired`, and once the
/// owning task applied it the confirmed own-key surrender and the
/// approval of the staged successor both went away until the next pass.
#[tokio::test]
async fn a_lapsed_trust_window_keeps_the_local_conclusion_of_a_later_pass() {
    let (runtime, verifier) = evidence_runtime();
    let mut owner = MembershipOwner::new(&runtime.shared);
    let window_end = Instant::now() + Duration::from_secs(20);
    let after_window = window_end + Duration::from_secs(1);
    let missing_key = MembershipReadiness::Unready(MembershipUnreadyReason::MissingLocalKey);
    let expired = MembershipReadiness::Unready(MembershipUnreadyReason::CheckpointExpired);
    let approved = LocalKeyApproval::Approved { record_version: 1 };

    owner.conclude_pass(ready_over(&verifier, window_end));
    assert_eq!(latched(&runtime), MembershipReadiness::Ready);
    // Control: the window does lapse, and a `Ready` relay reads expired.
    assert_eq!(
        runtime
            .published()
            .view_at(Utc::now(), after_window)
            .readiness,
        expired
    );

    for _ in 0..OWN_KEY_SURRENDER_CONFIRMATIONS {
        owner.conclude_pass(missing_local_key_over(&verifier));
    }
    assert_eq!(latched(&runtime), missing_key);
    assert!(runtime.own_key_surrender_required());
    assert_eq!(runtime.local_key_approval(SUCCESSOR_SPKI), approved);
    assert!(
        runtime.published().evidence.trust().is_some(),
        "the unready pass dropped the window this test lapses"
    );

    // A reader past the window still answers what the latest pass found.
    let view = runtime.published().view_at(Utc::now(), after_window);
    assert_eq!(
        view.readiness, missing_key,
        "a read past the earlier Ready pass's window replaced the later pass's conclusion"
    );
    assert_eq!(view.active_peer_count, 0);

    // And so does the owning task once it applies that expiry.
    let invalidations = owner.state.expire_if_needed(Utc::now(), after_window);
    owner.publish();
    dispatch_invalidations(invalidations);
    assert_eq!(
        latched(&runtime),
        missing_key,
        "the owning task's expiry sweep replaced the later pass's conclusion"
    );
    assert!(
        runtime.own_key_surrender_required(),
        "the confirmed own-key surrender was withdrawn by a lapsed older window"
    );
    assert_eq!(
        runtime.local_key_approval(SUCCESSOR_SPKI),
        approved,
        "the staged successor stopped being approved when an older window lapsed"
    );
}

/// M6-C276 (1), the other side: a lapsed window still overwrites every
/// reason that is not a later pass's conclusion about this relay's own
/// record, and still withdraws the admissions such a reason left alone.
#[tokio::test]
async fn a_lapsed_trust_window_still_expires_every_other_readiness() {
    let expired = MembershipReadiness::Unready(MembershipUnreadyReason::CheckpointExpired);
    for kept in [
        MembershipUnreadyReason::MissingLocalKey,
        MembershipUnreadyReason::MissingLocalMembership,
    ] {
        let kept = MembershipReadiness::Unready(kept);
        assert_eq!(readiness_after_trust_expiry(&kept), kept);
    }
    for current in [
        MembershipReadiness::Starting,
        MembershipReadiness::Ready,
        MembershipReadiness::Unready(MembershipUnreadyReason::UnknownAuthority),
        MembershipReadiness::Unready(MembershipUnreadyReason::CheckpointExpired),
        MembershipReadiness::Unready(MembershipUnreadyReason::CatalogUnavailable),
        MembershipReadiness::Unready(MembershipUnreadyReason::MembershipRejected),
        MembershipReadiness::Unready(MembershipUnreadyReason::PersistenceUnavailable),
        MembershipReadiness::Unready(MembershipUnreadyReason::Cancelled),
    ] {
        assert_eq!(
            readiness_after_trust_expiry(&current),
            expired,
            "{current:?}"
        );
    }

    // A failed catalog read after `Ready` leaves the admission standing;
    // the window lapsing must still end it and read `CheckpointExpired`.
    let (runtime, verifier) = evidence_runtime();
    let mut owner = MembershipOwner::new(&runtime.shared);
    let window_end = Instant::now() + Duration::from_secs(20);
    let after_window = window_end + Duration::from_secs(1);
    owner.conclude_pass(ready_over(&verifier, window_end));
    let (admitted, _) = owner.state.admit_peer(
        PeerIdentity::new(EVIDENCE_NODE, "boot-b", SUCCESSOR_SPKI),
        Utc::now(),
        Instant::now(),
    );
    let (admission, _) = admitted.expect("the ready runtime admits the approved peer key");
    owner.conclude_pass(PassOutput {
        conclusion: PassConclusion::Failed(MembershipRuntimeError::Source(
            MembershipSourceError::Catalog,
        )),
        notes: pass_notes(),
    });
    assert_eq!(
        latched(&runtime),
        MembershipReadiness::Unready(MembershipUnreadyReason::CatalogUnavailable)
    );
    assert!(!admission.is_invalidated());

    assert_eq!(
        runtime
            .published()
            .view_at(Utc::now(), after_window)
            .readiness,
        expired
    );
    let invalidations = owner.state.expire_if_needed(Utc::now(), after_window);
    owner.publish();
    dispatch_invalidations(invalidations);
    assert_eq!(latched(&runtime), expired);
    assert!(admission.is_invalidated());
}

/// A catalog outage preserves the existing admission and can recover
/// before either the refresh loop or the one-second rebalancer runs.
#[tokio::test]
async fn even_out_observes_catalog_loss_with_unchanged_signed_routes() {
    use crate::even_out::{EvenOut, LOOK, RelayLoad};
    use crate::peer_runtime::peer_readiness::PeerListenerState;

    let (runtime, verifier) =
        evidence_runtime_for(&[(EVIDENCE_NODE, SERVED_SPKI), ("relay-b", SUCCESSOR_SPKI)]);
    let mut owner = MembershipOwner::new(&runtime.shared);
    let window = Instant::now() + Duration::from_secs(20);
    owner.conclude_pass(ready_over(&verifier, window));
    let (admitted, _) = owner.state.admit_peer(
        PeerIdentity::new("relay-b", "boot-b", SUCCESSOR_SPKI),
        Utc::now(),
        Instant::now(),
    );
    let (admission, _) = admitted.expect("admit signed peer");
    let targets = || {
        runtime
            .verified_peer_route_targets()
            .into_iter()
            .filter(|route| route.node_id() != EVIDENCE_NODE)
            .collect::<Vec<_>>()
    };
    let signed = targets();
    assert_eq!(signed.len(), 1);
    let readiness = Arc::new(PeerReadiness::new(1).expect("capacity"));
    runtime.track_settling(&readiness);
    readiness.set_listener_state(PeerListenerState::Bound);
    readiness.set_available_capacity(1).await;
    let revision = readiness
        .replace_required_routes_with_revision(signed.clone())
        .await
        .expect("signed routes");
    let observe = async |at| {
        let load = RelayLoad {
            held: 0,
            ready_for: 60,
        };
        assert!(
            readiness
                .record_probe_with_load_at(revision, &signed[0], SUCCESSOR_SPKI, Some((load, at)))
                .await
                .expect("count")
        );
        readiness.peer_loads(signed.clone())
    };
    let now = Instant::now();
    let initial = observe(now).await;
    let mut even = EvenOut::new(10);
    even.went(100, 0);
    let start = now.checked_sub(LOOK * 31).expect("settled");
    assert_eq!(even.may_go_for(start, true, &initial), 0);
    assert_eq!(even.may_go_for(now, true, &initial), 10);
    even.went(90, 10);

    // A normal renewal cannot restart settling.
    owner.conclude_pass(ready_over(&verifier, window));
    assert!(readiness.confirms_loads(&initial));
    owner.conclude_pass(PassOutput {
        conclusion: PassConclusion::Failed(MembershipRuntimeError::Source(
            MembershipSourceError::Catalog,
        )),
        notes: pass_notes(),
    });
    assert_eq!(
        latched(&runtime),
        MembershipReadiness::Unready(MembershipUnreadyReason::CatalogUnavailable)
    );
    assert!(!admission.is_invalidated());
    owner.conclude_pass(ready_over(&verifier, window));
    assert_eq!(runtime.readiness(), MembershipReadiness::Ready);
    assert!(
        !admission.is_invalidated(),
        "same admitted peer after recovery"
    );
    assert_eq!(targets(), signed);
    assert!(readiness.is_ready_for(&signed));
    let recovered = readiness.peer_loads(signed.clone());
    assert_eq!(initial.samples, recovered.samples);
    assert_eq!(initial.generation, recovered.generation);
    assert_ne!(initial.ready_period, recovered.ready_period);
    assert!(!readiness.confirms_loads(&initial), "old queued decision");
    assert!(readiness.confirms_loads(&recovered));

    let again = now + LOOK;
    assert_eq!(even.may_go_for(again, true, &recovered), 0);
    assert_eq!(even.load(again).expect("new count").ready_for, 0);
    for seconds in [29, 30] {
        let at = again + LOOK * seconds;
        let refreshed = observe(at).await;
        assert_eq!(
            even.may_go_for(at, true, &refreshed),
            if seconds == 30 { 10 } else { 0 }
        );
        assert_eq!(even.load(at).expect("local load").ready_for, seconds);
    }

    // A ready directory can also withdraw the proved pin and return
    // to the previous one before a single route refresh occurs.
    let (_, changed) =
        evidence_runtime_for(&[(EVIDENCE_NODE, SERVED_SPKI), ("relay-b", &"c".repeat(64))]);
    let before = readiness.peer_loads(signed.clone());
    owner.conclude_pass(ready_over(&changed, window));
    assert_eq!(runtime.readiness(), MembershipReadiness::Ready);
    assert!(!readiness.is_ready_for(&targets()));
    owner.conclude_pass(ready_over(&verifier, window));
    assert_eq!(targets(), signed);
    assert!(!readiness.confirms_loads(&before), "temporary pin change");
}

/// An overlapping key preserves the signed route while its proven pin
/// expires. A renewal during that gap can restore the exact old target.
#[tokio::test]
async fn even_out_rechecks_the_proven_peer_key_at_publication() {
    use crate::even_out::RelayLoad;
    use crate::peer_runtime::peer_readiness::PeerListenerState;

    for (proven, tolerance) in [(SUCCESSOR_SPKI, 0), (OVERLAP_SPKI, 0), (SUCCESSOR_SPKI, 1)] {
        let nodes = [(EVIDENCE_NODE, SERVED_SPKI), ("relay-b", SUCCESSOR_SPKI)];
        let expiry = Utc::now() + ChronoDuration::seconds(10);
        let (runtime, old) = evidence_runtime_with_overlap(&nodes, Some(expiry));
        let (_, new) =
            evidence_runtime_with_overlap(&nodes, Some(expiry + ChronoDuration::seconds(10)));
        let mut owner = MembershipOwner::new(&runtime.shared);
        let window = Instant::now() + Duration::from_secs(25);
        owner.conclude_pass(ready_over(&old, window));
        let targets = |directory: &MembershipVerifier, at| {
            route_targets_at(directory, at)
                .into_iter()
                .filter(|target| target.node_id() != EVIDENCE_NODE)
                .collect::<Vec<_>>()
        };
        let signed = targets(&old, Utc::now());
        assert_eq!(signed.len(), 1);
        assert_eq!(signed[0].approved_spki_sha256().len(), 2);
        assert_eq!(targets(&new, expiry), signed);
        let readiness = Arc::new(
            PeerReadiness::new(1)
                .expect("capacity")
                .tolerating(tolerance),
        );
        runtime.track_settling(&readiness);
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        let revision = readiness
            .replace_required_routes_with_revision(signed.clone())
            .await
            .expect("overlap");
        let sample = (
            RelayLoad {
                held: 17,
                ready_for: 60,
            },
            Instant::now(),
        );
        assert!(
            readiness
                .record_probe_with_load_at(revision, &signed[0], proven, Some(sample))
                .await
                .expect("proven key")
        );
        let before = readiness.peer_loads(signed.clone());
        assert!(readiness.confirms_loads(&before));
        let remaining = targets(&old, expiry);
        assert_eq!(remaining.len(), 1);
        assert_eq!(
            remaining[0].approved_spki_sha256(),
            &[OVERLAP_SPKI.to_owned()]
        );
        let stays_ready = proven == OVERLAP_SPKI || tolerance > 0;
        assert_eq!(readiness.is_ready_for(&remaining), stays_ready);
        let PassConclusion::Ready(install) = ready_over(&new, window).conclusion else {
            panic!("renewed keys");
        };
        let (_, invalidations) = owner.state.install_ready(*install);
        assert!(invalidations.is_empty());
        owner.publish_at_boundary(|| (expiry, Instant::now()));
        assert!(readiness.is_ready_for(&signed));
        assert_eq!(readiness.confirms_loads(&before), stays_ready);
        let after = readiness.peer_loads(signed);
        assert_eq!(before.ready_period == after.ready_period, stays_ready);
        assert!(readiness.confirms_loads(&after));
    }
}

/// Renew the same directory while the previous trust deadline passes.
/// A synchronous reader may still have its old snapshot. The delayed
/// owner expiry sweep sees the renewal in either case.
#[tokio::test]
async fn even_out_observes_trust_expiry_at_publication_and_at_admission() {
    use crate::peer_runtime::peer_readiness::PeerListenerState;

    let (runtime, verifier) = evidence_runtime_for(&[(EVIDENCE_NODE, SERVED_SPKI)]);
    let mut owner = MembershipOwner::new(&runtime.shared);
    let readiness = Arc::new(PeerReadiness::new(1).expect("capacity"));
    runtime.track_settling(&readiness);
    readiness.set_listener_state(PeerListenerState::Bound);
    readiness.set_available_capacity(1).await;
    readiness
        .replace_required_routes([])
        .await
        .expect("only self");
    assert!(readiness.is_ready_for(&[]));
    let period = || readiness.peer_loads(Vec::new()).ready_period;

    for observed in [false, true] {
        let window = Instant::now() + Duration::from_secs(10);
        owner.conclude_pass(ready_over(&verifier, window));
        let old = runtime.published();
        let before = period();
        let mut partial = owner.state.published(owner.liveness);
        partial.active_peer_deadlines.push(Instant::now());
        let one = runtime.expiry_view(&partial, Utc::now(), Instant::now());
        assert!(one.owner_must_expire);
        assert_eq!(one.readiness, MembershipReadiness::Ready);
        assert_eq!(
            period(),
            before,
            "individual admission expiry is not a relay outage"
        );
        assert!(old.permits_settling(
            &readiness,
            EVIDENCE_NODE,
            Utc::now(),
            Instant::now(),
            &mut None
        ));
        let renewal = ready_over(&verifier, window + Duration::from_secs(10));
        let PassConclusion::Ready(install) = renewal.conclusion else {
            panic!("fresh trust");
        };
        let (_, invalidations) = owner.state.install_ready(*install);
        assert!(invalidations.is_empty());

        owner.publish_at_boundary(|| {
            assert_eq!(period(), before, "both directory checks passed");
            if observed {
                let view = runtime.expiry_view(&old, Utc::now(), window);
                assert_eq!(
                    view.readiness,
                    MembershipReadiness::Unready(MembershipUnreadyReason::CheckpointExpired)
                );
                assert_ne!(
                    period(),
                    before,
                    "admission invalidates settled evidence immediately"
                );
            }
            (Utc::now(), window)
        });
        assert_ne!(
            period(),
            before,
            "the write itself must catch an unobserved expiry"
        );
        owner.expire();
        assert_eq!(runtime.readiness(), MembershipReadiness::Ready);
        let fresh = period();
        owner.publish();
        assert_eq!(period(), fresh, "continuous trust preserves settled time");
    }
}

/// Task row MPATH-04: the first stream of a peer is a change that readers
/// see.  A later one is not, so it neither copies the state for them nor
/// wakes the refresh loop.
#[tokio::test]
async fn mpath04_only_a_new_peer_admission_is_published() {
    let (runtime, verifier) = evidence_runtime();
    let mut owner = MembershipOwner::new(&runtime.shared);
    let window_end = Instant::now() + Duration::from_secs(20);
    owner.conclude_pass(ready_over(&verifier, window_end));
    let mut admit = |spki: &str| {
        let (reply, mut answer) = oneshot::channel();
        owner.on_command(Command::AdmitPeer {
            identity: PeerIdentity::new(EVIDENCE_NODE, "boot-b", spki),
            reply,
        });
        answer.try_recv().expect("answered")
    };
    let mut changes = runtime.changes();
    let published = |changes: &mut MembershipChanges| {
        let changed = changes.0.has_changed().expect("the runtime is held");
        changes.0.mark_unchanged();
        changed
    };
    changes.0.mark_unchanged();
    let first = admit(SUCCESSOR_SPKI).expect("admitted");
    assert!(published(&mut changes));
    assert_eq!(runtime.published().active_peer_deadlines.len(), 1);
    let second = admit(SUCCESSOR_SPKI).expect("admitted again");
    assert!(!published(&mut changes));
    assert!(!first.is_invalidated() && !second.is_invalidated());
    // A refusal is published as before.
    assert!(admit("another-key").is_err());
    assert!(published(&mut changes));
}

/// A callback that panics on the first admission of a batch must not
/// leave the later ones live, and the owning task it takes down must be
/// visible through the runtime handle, reading fail-closed.
#[tokio::test]
async fn a_panicking_callback_leaves_no_admission_live_and_latches_owner_failure() {
    let runtime = dispatcher_test_runtime();
    let mut owner = MembershipOwner::new(&runtime.shared);
    // Control: the owner can publish Ready, so the assertions below can
    // fail.
    owner.conclude_pass(ready_conclusion(&owner));
    assert_eq!(latched(&runtime), MembershipReadiness::Ready);
    assert_eq!(runtime.owner_state(), MembershipOwnerState::Live);

    let called = Arc::new(AtomicBool::new(false));
    let panicking: PeerInvalidationCallback = {
        let called = Arc::clone(&called);
        Arc::new(move |_: PeerIdentity, _: PeerInvalidationReason| {
            called.store(true, Ordering::Release);
            panic!("synthetic callback panic");
        })
    };
    let (first, first_invalidation) = live_invalidation("peer-a", Some(panicking));
    let (second, second_invalidation) = live_invalidation("peer-b", None);
    let (third, third_invalidation) = live_invalidation("peer-c", None);
    let task = tokio::spawn(async move {
        let _owner = owner;
        dispatch_invalidations(vec![
            first_invalidation,
            second_invalidation,
            third_invalidation,
        ]);
    });
    let joined = task.await;
    assert!(
        joined.is_err_and(|error| error.is_panic()),
        "the callback did not panic the owning task"
    );
    assert!(called.load(Ordering::Acquire));
    for (name, cancellation) in [("first", &first), ("second", &second), ("third", &third)] {
        assert!(
            cancellation.is_cancelled(),
            "the {name} admission stayed live after the callback panicked"
        );
        assert_eq!(
            cancellation.reason(),
            Some(PeerInvalidationReason::MembershipRevoked)
        );
    }
    assert_eq!(runtime.owner_state(), MembershipOwnerState::Failed);
    assert_eq!(
        latched(&runtime),
        MembershipReadiness::Unready(MembershipUnreadyReason::Cancelled)
    );
    assert_eq!(runtime.snapshot().active_peer_count, 0);
    assert!(runtime.verified_peer_route_targets().is_empty());
}

/// An owning task dropped without a panic (its Tokio runtime shut down)
/// while it had published `Ready` leaves the runtime reading not-ready.
#[test]
fn a_dropped_owner_leaves_readers_failed_closed() {
    let tokio_runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let runtime = dispatcher_test_runtime();
    let stand_in = tokio_runtime.block_on(async {
        // Start the real owning task, then publish `Ready` the only way
        // these tests can: through a stand-in owner's concluded pass.
        let bounds = runtime.surrender_bounds();
        runtime.set_surrender_bounds(bounds).await;
        let mut owner = MembershipOwner::new(&runtime.shared);
        owner.conclude_pass(ready_conclusion(&owner));
        owner
    });
    assert_eq!(latched(&runtime), MembershipReadiness::Ready);
    assert_eq!(runtime.owner_state(), MembershipOwnerState::Live);

    // The real owning task is dropped, not panicking, with the runtime
    // handle still held.
    drop(tokio_runtime);
    assert_eq!(runtime.owner_state(), MembershipOwnerState::Stopped);
    assert_eq!(
        latched(&runtime),
        MembershipReadiness::Unready(MembershipUnreadyReason::Cancelled)
    );
    assert_ne!(runtime.readiness(), MembershipReadiness::Ready);
    assert_eq!(
        runtime.local_key_approval("test-spki"),
        LocalKeyApproval::NotReady
    );
    assert!(runtime.verified_peer_route_targets().is_empty());

    // Later commands are refused rather than hanging.
    let later = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let refused = later.block_on(runtime.reconcile_once());
    assert!(matches!(refused, Err(MembershipRuntimeError::Cancelled)));
    drop(stand_in);
    assert_eq!(
        latched(&runtime),
        MembershipReadiness::Unready(MembershipUnreadyReason::Cancelled)
    );
}

/// `Cancel` that arrives while a pass is in flight is final: the pass
/// concludes `Ready` afterwards and the runtime stays cancelled.
#[tokio::test]
async fn a_pass_that_concludes_after_cancel_stays_cancelled() {
    let runtime = dispatcher_test_runtime();
    let mut owner = MembershipOwner::new(&runtime.shared);
    let (reply, mut answer) = oneshot::channel();
    owner.pass = Some(InFlightPass {
        stage: PassStage::Fetching(Box::pin(std::future::pending())),
        reply,
    });
    let conclusion = ready_conclusion(&owner);

    let (cancelled, _) = oneshot::channel();
    owner.on_command(Command::Cancel { reply: cancelled });
    owner.conclude_pass(conclusion);

    assert!(matches!(
        answer.try_recv(),
        Ok(Err(MembershipRuntimeError::Cancelled))
    ));
    assert_eq!(
        latched(&runtime),
        MembershipReadiness::Unready(MembershipUnreadyReason::Cancelled)
    );
    assert_eq!(runtime.snapshot().generation, 0);

    // No later pass starts either.
    let (reply, mut answer) = oneshot::channel();
    owner.on_command(Command::Reconcile { reply });
    assert!(owner.pass.is_none());
    assert!(matches!(
        answer.try_recv(),
        Ok(Err(MembershipRuntimeError::Cancelled))
    ));

    // Control: the same conclusion without a cancel installs Ready.
    let control_runtime = dispatcher_test_runtime();
    let mut control = MembershipOwner::new(&control_runtime.shared);
    control.conclude_pass(ready_conclusion(&control));
    assert_eq!(latched(&control_runtime), MembershipReadiness::Ready);
}

/// M6-C276 (4): the identity switch applies trust expiry before it reads
/// the readiness it approves from.  A `Ready` whose trust window has
/// passed on the monotonic clock, which no reader has observed yet, must
/// not approve a switch.
#[tokio::test]
async fn an_identity_switch_applies_trust_expiry_before_it_reads_readiness() {
    fn switch(owner: &mut MembershipOwner) -> (SwitchAnswer, bool) {
        let installed = Arc::new(AtomicBool::new(false));
        let install: InstallIdentity = {
            let installed = Arc::clone(&installed);
            Box::new(move || {
                installed.store(true, Ordering::Release);
                true
            })
        };
        let answer = owner.switch_local_serving_spki(SUCCESSOR_SPKI.to_owned(), install);
        (answer, installed.load(Ordering::Acquire))
    }

    // Control: inside the window the same evidence approves the switch.
    let (runtime, verifier) = evidence_runtime();
    let mut owner = MembershipOwner::new(&runtime.shared);
    owner.conclude_pass(ready_over(
        &verifier,
        Instant::now() + Duration::from_secs(20),
    ));
    let (answer, installed) = switch(&mut owner);
    assert!(matches!(answer, SwitchAnswer::Installed));
    assert!(installed);
    assert_eq!(
        runtime.local_serving_spki().as_deref(),
        Some(SUCCESSOR_SPKI)
    );

    // The window has passed on the monotonic clock only: every
    // wall-clock check the approval makes still passes.
    let (runtime, verifier) = evidence_runtime();
    let mut owner = MembershipOwner::new(&runtime.shared);
    owner.conclude_pass(ready_over(&verifier, Instant::now()));
    assert_eq!(latched(&runtime), MembershipReadiness::Ready);
    let (answer, installed) = switch(&mut owner);
    assert!(
        matches!(
            answer,
            SwitchAnswer::NotApproved(LocalKeyApproval::NotReady)
        ),
        "the switch was approved from a Ready whose trust window had passed"
    );
    assert!(!installed, "the identity was installed after trust expired");
    assert_eq!(runtime.local_serving_spki().as_deref(), Some(SERVED_SPKI));
    assert_eq!(
        latched(&runtime),
        MembershipReadiness::Unready(MembershipUnreadyReason::CheckpointExpired)
    );

    // M8-C65 is unchanged: a later pass's `MissingLocalKey` still
    // approves the successor after that older window has passed.
    let (runtime, verifier) = evidence_runtime();
    let mut owner = MembershipOwner::new(&runtime.shared);
    owner.conclude_pass(ready_over(&verifier, Instant::now()));
    owner.conclude_pass(missing_local_key_over(&verifier));
    let (answer, installed) = switch(&mut owner);
    assert!(matches!(answer, SwitchAnswer::Installed));
    assert!(installed);
}

/// M6-C276 (2): a pass that persisted a fence and then failed before it
/// had a candidate leaves the live verifier below the durable store.  The
/// fences in force, and the verifier the next pass verifies against, must
/// not be below the store.
#[tokio::test]
async fn a_failed_pass_never_leaves_the_fences_below_the_durable_store() {
    let runtime = dispatcher_test_runtime();
    let mut owner = MembershipOwner::new(&runtime.shared);
    assert_eq!(runtime.version_state().checkpoint_version, None);

    let mut persisted = runtime.version_state();
    persisted.checkpoint_version = Some(7);
    persisted.node_versions.insert("relay-b".to_owned(), 4);
    owner.conclude_pass(PassOutput {
        conclusion: PassConclusion::Failed(MembershipRuntimeError::Source(
            MembershipSourceError::Catalog,
        )),
        notes: PassNotes {
            last_persisted: Some(persisted.clone()),
            local_gap: None,
            publisher_outage: false,
        },
    });
    assert_eq!(
        latched(&runtime),
        MembershipReadiness::Unready(MembershipUnreadyReason::CatalogUnavailable)
    );
    assert_eq!(
        runtime.version_state(),
        persisted,
        "the fences in force are below what the failed pass persisted"
    );
    assert_eq!(
        owner
            .candidate_verifier()
            .expect("the durable fences apply")
            .version_state(),
        persisted,
        "the next pass would verify below what the failed pass persisted"
    );
    // The live verifier keeps its evidence: only the fences move.
    assert_eq!(
        owner.state.verifier.version_state().checkpoint_version,
        None
    );

    // A fence is the higher of the two, in both directions.
    let mut higher = persisted.clone();
    higher.checkpoint_version = Some(9);
    higher.node_versions.insert("relay-b".to_owned(), 2);
    higher.node_versions.insert("relay-c".to_owned(), 1);
    let merged = fences_in_force(higher, Some(&persisted));
    assert_eq!(merged.checkpoint_version, Some(9));
    assert_eq!(merged.node_versions.get("relay-b"), Some(&4));
    assert_eq!(merged.node_versions.get("relay-c"), Some(&1));
}

/// A fence restored while a pass is in flight is applied after the pass
/// installs its verifier, so the published fence never goes down.
#[tokio::test]
async fn a_fence_restored_during_a_pass_survives_the_pass() {
    let runtime = dispatcher_test_runtime();
    let mut owner = MembershipOwner::new(&runtime.shared);
    let (reply, _answer) = oneshot::channel();
    owner.pass = Some(InFlightPass {
        stage: PassStage::Fetching(Box::pin(std::future::pending())),
        reply,
    });
    // The pass verifies against the verifier as it is before the restore.
    let conclusion = ready_conclusion(&owner);

    let mut fences = runtime.version_state();
    fences.checkpoint_version = Some(9);
    let (reply, mut restored) = oneshot::channel();
    owner.on_command(Command::RestoreVersionState {
        version_state: fences,
        reply,
    });
    assert!(
        restored.try_recv().is_err(),
        "the restore was answered while a pass could still overwrite it"
    );

    owner.conclude_pass(conclusion);
    assert!(matches!(restored.try_recv(), Ok(Ok(()))));
    assert_eq!(latched(&runtime), MembershipReadiness::Ready);
    assert_eq!(
        runtime.version_state().checkpoint_version,
        Some(9),
        "the pass installed its verifier over the restored fence"
    );
}

#[test]
fn admission_cancellation_keeps_first_invalidation_reason() {
    let token = CancellationToken::new();
    let edge = AdmissionEdge::live(token.clone());
    let cancellation = PeerAdmissionCancellation {
        edge: edge.clone(),
        expires_at: None,
    };
    assert!(edge.latch(PeerInvalidationReason::TrustExpired));
    assert!(!edge.latch(PeerInvalidationReason::MembershipChanged));
    token.cancel();
    assert_eq!(
        cancellation.reason(),
        Some(PeerInvalidationReason::TrustExpired)
    );
}

#[test]
fn verified_evidence_transition_table() {
    let at = |seconds: i64| DateTime::from_timestamp(1_800_000_000 + seconds, 0).expect("instant");
    let checkpoint = |version| VerifiedCheckpoint {
        version,
        expires_at: at(60),
        verified_at: at(0),
    };
    let trust = |seconds| TrustWindow {
        expires_at: at(seconds),
        deadline: Instant::now() + Duration::from_secs(60),
    };
    let first = trust(30);
    let unverified = VerifiedEvidence::Unverified;
    assert_eq!((unverified.checkpoint(), unverified.trust()), (None, None));

    // An unready pass records its checkpoint and no trust window.
    let checkpointed = unverified.checkpoint_verified(checkpoint(1));
    assert_eq!(checkpointed, VerifiedEvidence::Checkpoint(checkpoint(1)));
    assert_eq!(
        checkpointed.checkpoint_verified(checkpoint(2)),
        VerifiedEvidence::Checkpoint(checkpoint(2))
    );
    assert_eq!(checkpointed.trust(), None);

    // A ready pass records both, from every state.
    let trusted = VerifiedEvidence::Trusted {
        checkpoint: checkpoint(3),
        trust: first,
    };
    assert_eq!(unverified.ready(checkpoint(3), first), trusted);
    assert_eq!(checkpointed.ready(checkpoint(3), first), trusted);
    let second = trust(45);
    assert_eq!(
        trusted.ready(checkpoint(4), second),
        VerifiedEvidence::Trusted {
            checkpoint: checkpoint(4),
            trust: second,
        }
    );

    // A later unready pass replaces the checkpoint and keeps the window;
    // nothing returns to a state without one.
    let stale = trusted.checkpoint_verified(checkpoint(5));
    assert_eq!(
        stale,
        VerifiedEvidence::Trusted {
            checkpoint: checkpoint(5),
            trust: first,
        }
    );
    assert_eq!(stale.checkpoint(), Some(checkpoint(5)));
    assert_eq!(stale.trust(), Some(first));
}

#[test]
fn admission_edge_transition_table() {
    use AdmissionEdgeState::{Cancelled, Invalidating, Live};
    use PeerInvalidationReason::{MembershipChanged, TrustExpired};
    // The reason conversion is one-to-one, and unclassified is its own
    // code.
    assert_eq!(PeerInvalidationReason::decode(UNCLASSIFIED_REASON), None);
    assert_eq!(PeerInvalidationReason::encode(None), UNCLASSIFIED_REASON);
    assert_eq!(PeerInvalidationReason::decode(u8::MAX), None);
    for reason in PeerInvalidationReason::ALL {
        let code = PeerInvalidationReason::encode(Some(reason));
        assert_ne!(code, UNCLASSIFIED_REASON);
        assert_eq!(PeerInvalidationReason::decode(code), Some(reason));
    }

    // Live -> Cancelled(reason), through Invalidating.
    let edge = AdmissionEdge::live(CancellationToken::new());
    assert_eq!(edge.state(), Live);
    assert!(edge.latch(TrustExpired));
    assert_eq!(edge.state(), Invalidating(TrustExpired));
    assert_eq!(edge.invalidate(TrustExpired), Cancelled(Some(TrustExpired)));
    // Cancelled is terminal: no later reason or close changes it.
    assert_eq!(
        edge.invalidate(MembershipChanged),
        Cancelled(Some(TrustExpired))
    );
    assert_eq!(edge.close(), Cancelled(Some(TrustExpired)));

    // Invalidating keeps its first reason when a second dispatch wins
    // the cancel.
    let edge = AdmissionEdge::live(CancellationToken::new());
    assert!(edge.latch(TrustExpired));
    assert!(!edge.latch(MembershipChanged));
    assert_eq!(
        edge.invalidate(MembershipChanged),
        Cancelled(Some(TrustExpired))
    );

    // Live -> Cancelled(None) by close or by the bare token; a reason
    // dispatched afterwards is latched but the edge stays cancelled.
    let edge = AdmissionEdge::live(CancellationToken::new());
    assert_eq!(edge.close(), Cancelled(None));
    let token = CancellationToken::new();
    let edge = AdmissionEdge::live(token.clone());
    token.cancel();
    assert_eq!(edge.state(), Cancelled(None));
    assert_eq!(
        edge.invalidate(MembershipChanged),
        Cancelled(Some(MembershipChanged))
    );

    // Clones share one edge.
    let edge = AdmissionEdge::live(CancellationToken::new());
    let cancellation = PeerAdmissionCancellation {
        edge: edge.clone(),
        expires_at: None,
    };
    edge.invalidate(MembershipChanged);
    assert_eq!(cancellation.state(), Cancelled(Some(MembershipChanged)));
}

#[test]
fn trust_expired_uses_typed_reason_or_passed_admission_deadline_only() {
    // No deadline and no invalidation: nothing is expired.
    let fresh = PeerAdmissionCancellation::from_token(CancellationToken::new());
    assert!(!fresh.trust_expired());
    assert_eq!(fresh.expires_at(), None);

    // A future monotonic deadline is not expiry, and neither is an
    // unclassified cancellation (for example a closed connection).
    let future = PeerAdmissionCancellation::from_token_with_deadline(
        CancellationToken::new(),
        Instant::now() + Duration::from_secs(60),
    );
    assert!(!future.trust_expired());
    future.token().cancel();
    assert!(!future.trust_expired());

    // A passed deadline is positive evidence even before the dispatcher
    // cancels the edge.
    let passed = PeerAdmissionCancellation::from_token_with_deadline(
        CancellationToken::new(),
        Instant::now() - Duration::from_millis(1),
    );
    assert!(!passed.is_cancelled());
    assert!(passed.trust_expired());

    // The dispatcher's typed trust-expiry reason counts without a
    // deadline, while a different explicit reason is never reinterpreted
    // as expiry even after the deadline has passed.
    let typed = PeerAdmissionCancellation::from_token(CancellationToken::new())
        .with_reason_for_test(PeerInvalidationReason::TrustExpired);
    assert!(typed.trust_expired());
    let revoked_after_deadline = PeerAdmissionCancellation::from_token_with_deadline(
        CancellationToken::new(),
        Instant::now() - Duration::from_millis(1),
    )
    .with_reason_for_test(PeerInvalidationReason::MembershipRevoked);
    revoked_after_deadline.token().cancel();
    assert!(!revoked_after_deadline.trust_expired());
}

#[test]
fn response_is_bounded() {
    assert_eq!(
        CheckpointResponse::new(vec![0; MAX_CHECKPOINT_BYTES + 1]),
        Err(CheckpointAuthorityError::BodyTooLarge)
    );
    let response = CheckpointResponse::new(vec![0xff, 0x00]).expect("bounded response");
    let debug = format!("{response:?}");
    assert!(!debug.contains("ff"));
}

#[test]
fn membership_source_is_bounded_to_authorized_nodes() {
    let records = (0..=MAX_MEMBERSHIP_RECORDS)
        .map(|version| CatalogMembershipRecord {
            version: u64::try_from(version).expect("bounded test index") + 1,
            bytes: vec![1],
        })
        .collect();
    assert!(matches!(
        StaticMembershipSource::new(records),
        Err(MembershipSourceError::TooManyRecords)
    ));
}

#[tokio::test]
async fn catalog_membership_source_reads_the_full_directory() {
    let catalog = Arc::new(tunnel_catalog::MemoryCatalog::new());
    let records = (0..3)
        .map(|index| CatalogMembershipRecord {
            version: index + 1,
            bytes: format!(r#"{{"node_id":"relay-{index}"}}"#).into_bytes(),
        })
        .collect::<Vec<_>>();
    catalog
        .set_signed_memberships(records.clone())
        .await
        .expect("bounded membership directory");
    let source = CatalogMembershipSource::new(catalog);
    assert_eq!(
        source
            .read_signed_memberships()
            .await
            .expect("catalog read"),
        records
    );
}

#[test]
fn redacted_snapshot_does_not_serialize_signed_bytes_or_endpoint() {
    let snapshot = MembershipSnapshot {
        readiness: MembershipReadiness::Starting,
        generation: 1,
        checkpoint_version: Some(1),
        checkpoint_expires_at: None,
        trust_expires_at: None,
        trust_deadline_ms: None,
        last_verified_at: None,
        membership_count: 0,
        active_peer_count: 0,
        memberships: Vec::new(),
    };
    let encoded = serde_json::to_string(&snapshot).expect("snapshot JSON");
    assert!(!encoded.contains("signed"));
    assert!(!encoded.contains("endpoint"));
}
