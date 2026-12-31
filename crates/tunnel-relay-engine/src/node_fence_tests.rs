//! Task row M6-C40: the relay side of the node boot fence.
//!
//! The catalog half (which boot may take a record over, which writes are
//! refused) is proven against real Redis in
//! `tunnel-catalog/tests/redis_cluster.rs`.  These tests run real relay
//! actors over one shared [`MemoryCatalog`], which implements the same fence
//! contract, as two processes of one node: an earlier boot and the boot that
//! replaced it.

use std::{sync::Arc, time::Duration};

use chrono::{Duration as ChronoDuration, Utc};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{
    ApprovedJwk, Catalog, CatalogFixture, CredentialRecord, FixtureDevice, MembershipRecord,
    MembershipRole, MemoryCatalog, NodeFenceState, OidcConfig, OidcVerifier, RelayBeacon,
    SharedCatalog, TenantRecord, UserRecord,
};
use tunnel_protocol::ControlMessage;
use uuid::Uuid;

use crate::node_fence::*;
use crate::{
    RelayError, RelayOptions,
    actor::{ControlOutbound, ControlRegistration, RelayHandle},
    relay_beacon::test_support::{BeaconFault, SwitchableBeacons},
};

const INCARNATION: &str = "c40-incarnation";
const NODE_ID: &str = "relay-a";
const EARLIER_BOOT: &str = "boot-earlier";
const LATER_BOOT: &str = "boot-later";
const DEVICE_SPKI: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
/// The owner lease of these relays: the production default.
const OWNER_LEASE: Duration = Duration::from_secs(30);
/// The bound on a fenced relay ending its sessions once it knows: two
/// maintenance ticks of 500 ms and scheduling slack.  The lease is 30 s.
const FENCED_CLOSE_BOUND: Duration = Duration::from_secs(3);

fn boot(boot_id: &str) -> RelayBeacon {
    RelayBeacon {
        deployment_incarnation: INCARNATION.to_owned(),
        node_id: NODE_ID.to_owned(),
        boot_id: boot_id.to_owned(),
    }
}

fn seeded_fixture() -> (CatalogFixture, Uuid, Uuid) {
    let tenant_id = Uuid::from_u128(0xC40_0001);
    let user_id = Uuid::from_u128(0xC40_0002);
    let device_id = Uuid::from_u128(0xC40_0003);
    let now = Utc::now();
    (
        CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id,
                display_name: "c40-tenant".to_owned(),
                active: true,
            }],
            users: vec![UserRecord {
                user_id,
                display_name: "C40 User".to_owned(),
            }],
            memberships: vec![MembershipRecord {
                tenant_id,
                user_id,
                role: MembershipRole::Member,
                active: true,
            }],
            devices: vec![FixtureDevice {
                tenant_id,
                device_id,
                owner_user_id: user_id,
                display_name: "C40 Device".to_owned(),
                active: true,
                last_seen_at: Some(now),
            }],
            credentials: vec![CredentialRecord {
                tenant_id,
                device_id,
                credential_id: Uuid::from_u128(0xC40_0004),
                spki_fingerprint: DEVICE_SPKI.to_owned(),
                serial: Some("c40".to_owned()),
                not_before: now - ChronoDuration::seconds(1),
                expires_at: now + ChronoDuration::hours(1),
                revoked_at: None,
                active: true,
            }],
            ..CatalogFixture::default()
        },
        tenant_id,
        device_id,
    )
}

/// One relay process of [`NODE_ID`]: it takes the node's fence, as
/// `start_inner` does, before its actor exists.
struct Process {
    relay: RelayHandle,
    fence: Arc<NodeFence>,
    cancel: CancellationToken,
}

impl Process {
    async fn start(catalog: &MemoryCatalog, boot_id: &str, owner_lease: Duration) -> Self {
        let jwk = ApprovedJwk::from_ed25519_der("c40", &[0_u8; 32]).expect("test OIDC key");
        let oidc = OidcConfig::new("https://issuer.example", ["audience".to_owned()], vec![jwk])
            .expect("test OIDC config");
        let cancel = CancellationToken::new();
        let mut options = RelayOptions::new(Arc::new(
            OidcVerifier::new(oidc).expect("test OIDC verifier"),
        ));
        options.shutdown = cancel.clone();
        options.owner_lease = owner_lease;
        options.deployment_incarnation = INCARNATION.to_owned();
        options.node_id = NODE_ID.to_owned();
        options.boot_id = boot_id.to_owned();
        let shared: SharedCatalog = Arc::new(catalog.clone());
        let fence = NodeFence::new(INCARNATION, NODE_ID, boot_id);
        fence.establish(&shared).await.expect("take the node fence");
        let relay = RelayHandle::spawn_with_node_fence(options, shared, Arc::clone(&fence));
        Self {
            relay,
            fence,
            cancel,
        }
    }

    async fn register(
        &self,
        catalog: &MemoryCatalog,
        device_id: Uuid,
    ) -> Result<ControlRegistration, RelayError> {
        let identity = catalog
            .resolve_device(DEVICE_SPKI, Utc::now())
            .await
            .expect("device lookup")
            .expect("synthetic device identity");
        let mut hello = tunnel_protocol::Hello::new(
            "c40-registration",
            device_id.to_string(),
            u16::from(crate::PROTOCOL_MAJOR),
            0,
        );
        hello.features.push("echo".to_owned());
        self.relay
            .register_forwarded_control(identity, DEVICE_SPKI.to_owned(), hello)
            .await
    }

    /// The device with its first data socket too.  Only such a session is
    /// told why it ends: one still without it gets the close alone.
    async fn register_with_data(
        &self,
        catalog: &MemoryCatalog,
        device_id: Uuid,
    ) -> (ControlRegistration, crate::actor::DataRegistration) {
        let control = self
            .register(catalog, device_id)
            .await
            .expect("the device registers with the earlier boot");
        let ControlMessage::Welcome(welcome) =
            serde_json::from_str(&control.welcome).expect("a welcome")
        else {
            panic!("the first message is the welcome");
        };
        let identity = catalog
            .resolve_device(DEVICE_SPKI, Utc::now())
            .await
            .expect("device lookup")
            .expect("synthetic device identity");
        let data = self
            .relay
            .attach_forwarded_data(identity, DEVICE_SPKI.to_owned(), welcome.attachment_ticket)
            .await
            .expect("the first data socket attaches");
        (control, data)
    }

    async fn live_sessions(&self) -> usize {
        self.relay
            .snapshot()
            .await
            .expect("relay snapshot")
            .sessions
            .len()
    }

    async fn shutdown(self) {
        self.cancel.cancel();
        let _ = timeout(Duration::from_secs(5), self.relay.shutdown()).await;
    }
}

async fn seeded_catalog() -> (MemoryCatalog, Uuid, Uuid) {
    let catalog = MemoryCatalog::new();
    let (fixture, tenant_id, device_id) = seeded_fixture();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed the synthetic catalog");
    (catalog, tenant_id, device_id)
}

/// The boot the device's live owner record names, if any.
async fn owner_boot(catalog: &MemoryCatalog, tenant_id: Uuid, device_id: Uuid) -> Option<String> {
    catalog
        .current_owner(tenant_id, device_id, Utc::now())
        .await
        .expect("read the device owner")
        .map(|claim| claim.token.boot_id)
}

/// Read control messages until the carrier closes, within `bound`; return
/// the session rejection code and whether the carrier closed in time.
async fn rejection_within(
    control: &mut ControlRegistration,
    bound: Duration,
) -> (Option<String>, bool) {
    let deadline = tokio::time::Instant::now() + bound;
    let mut code = None;
    loop {
        match tokio::time::timeout_at(deadline, control.rx.recv()).await {
            Ok(Some(ControlOutbound::Text(mut text))) => {
                if let Ok(ControlMessage::Rejected(rejected)) =
                    serde_json::from_slice::<ControlMessage>(text.as_bytes())
                {
                    code = Some(rejected.code);
                }
                text.release();
            }
            Ok(Some(ControlOutbound::Close) | None) => return (code, true),
            Err(_) => return (code, false),
        }
    }
}

#[test]
fn m6c40_the_transition_table_and_the_shared_cell_agree() {
    use NodeFenceEvent::{Confirmed, Lost};
    use NodeFencePhase::{Fenced, Held};
    for (from, event, to) in [
        (Held, Confirmed, Held),
        (Held, Lost, Fenced),
        (Fenced, Lost, Fenced),
        // Only the catalog's answer to this relay's own check ends it.
        (Fenced, Confirmed, Held),
    ] {
        assert_eq!(from.on_event(event), to, "{from:?} on {event:?}");
    }
    // A byte no phase encodes to is the fail-closed phase.
    assert_eq!(NodeFencePhase::decode(7), Fenced);

    let fence = NodeFence::new(INCARNATION, NODE_ID, EARLIER_BOOT);
    fence.apply_for_test(Confirmed, NodeFenceEvidence::Refresh);
    assert_eq!(fence.phase(), Held);
    fence.apply_for_test(Lost, NodeFenceEvidence::Renew);
    fence.apply_for_test(Lost, NodeFenceEvidence::Claim);
    assert_eq!(fence.phase(), Fenced);
    assert_eq!(fence.diagnostics().recoveries, 0);
    fence.apply_for_test(Confirmed, NodeFenceEvidence::Refresh);
    assert_eq!(fence.phase(), Held);
    assert_eq!(fence.diagnostics().recoveries, 1);
}

/// A starting relay retries a lost connection a bounded number of times and
/// then refuses to start; a definite refusal is not retried.  A relay that
/// started without its fence could claim before any fence named its boot.
#[tokio::test(start_paused = true)]
async fn m6c40_establish_is_bounded_and_fails_the_start() {
    let catalog = SwitchableBeacons::new();
    let shared: SharedCatalog = catalog.clone();
    let fence = NodeFence::new(INCARNATION, NODE_ID, EARLIER_BOOT);

    catalog.set_writes(BeaconFault::Fail);
    assert_eq!(
        fence.establish(&shared).await,
        Err(NodeFenceNotEstablished {
            cause: NodeFenceEstablishFailure::Database,
            attempts: NODE_FENCE_ESTABLISH_ATTEMPTS,
        })
    );
    catalog.set_writes(BeaconFault::Hang);
    assert_eq!(
        fence.establish(&shared).await,
        Err(NodeFenceNotEstablished {
            cause: NodeFenceEstablishFailure::Deadline,
            attempts: NODE_FENCE_ESTABLISH_ATTEMPTS,
        })
    );
    catalog.set_writes(BeaconFault::Refuse);
    assert_eq!(
        fence.establish(&shared).await,
        Err(NodeFenceNotEstablished {
            cause: NodeFenceEstablishFailure::Refused,
            attempts: 1,
        })
    );
    // Nothing was written by the failed attempts.
    catalog.set_writes(BeaconFault::None);
    assert_eq!(
        shared
            .refresh_node_fence(&boot(LATER_BOOT), NODE_FENCE_TTL)
            .await
            .expect("no fence yet"),
        NodeFenceState::Held
    );
}

/// An unreachable catalog is not evidence either way: failed and hung
/// checks are counted and change nothing, fenced or not.  While another
/// boot holds the fence a fenced relay stays fenced however often it checks,
/// and **writes nothing**: the holder's fence is still the holder's.
#[tokio::test(start_paused = true)]
async fn m6c40_a_fenced_relay_stays_fenced_and_writes_nothing_while_another_boot_holds_the_fence() {
    let catalog = SwitchableBeacons::new();
    let shared: SharedCatalog = catalog.clone();
    let fence = NodeFence::new(INCARNATION, NODE_ID, EARLIER_BOOT);
    fence.establish(&shared).await.expect("establish");
    fence.check_once_for_test(&shared).await;
    catalog.set_writes(BeaconFault::Fail);
    fence.check_once_for_test(&shared).await;
    catalog.set_writes(BeaconFault::Hang);
    fence.check_once_for_test(&shared).await;
    catalog.set_writes(BeaconFault::None);
    assert_eq!(
        fence.diagnostics(),
        NodeFenceDiagnostics {
            phase: NodeFencePhase::Held,
            refreshes: 1,
            refresh_failures: 2,
            recoveries: 0,
        }
    );

    // Another process of the node starts.
    shared
        .establish_node_fence(&boot(LATER_BOOT), NODE_FENCE_TTL)
        .await
        .expect("the later boot takes the fence");
    fence.check_once_for_test(&shared).await;
    assert!(fence.is_fenced());
    // A failed check while fenced is not a recovery.
    catalog.set_writes(BeaconFault::Fail);
    fence.check_once_for_test(&shared).await;
    catalog.set_writes(BeaconFault::None);
    for _ in 0..5 {
        fence.check_once_for_test(&shared).await;
    }
    assert_eq!(
        fence.diagnostics(),
        NodeFenceDiagnostics {
            phase: NodeFencePhase::Fenced,
            refreshes: 1,
            refresh_failures: 3,
            recoveries: 0,
        }
    );
    // The fence is still the later boot's: it reads held, and it can delete
    // it, which it could not had the fenced relay written its own boot.
    assert_eq!(
        shared
            .read_node_fence(&boot(LATER_BOOT))
            .await
            .expect("fence read"),
        NodeFenceState::Held
    );
    assert!(
        shared
            .clear_node_fence(&boot(LATER_BOOT))
            .await
            .expect("the holder deletes its own fence"),
        "a fenced relay wrote over the holder's fence"
    );
}

/// The holder is gone without a word (a crash, a failed start whose release
/// did not land, a late establish from a process that never ran): its fence
/// lapses, and the fenced relay's next check takes the absent fence and the
/// relay leaves the fenced state.  It holds the fence from then on: a third
/// boot's refresh reads `fenced`.
#[tokio::test]
async fn m6c40_a_fenced_relay_recovers_once_the_holders_fence_has_lapsed() {
    let shared: SharedCatalog = Arc::new(MemoryCatalog::new());
    let fence = NodeFence::new(INCARNATION, NODE_ID, EARLIER_BOOT);
    fence.establish(&shared).await.expect("establish");
    // The memory catalog measures the lifetime on the real clock.
    let short = tunnel_catalog::MIN_NODE_FENCE_TTL;
    shared
        .establish_node_fence(&boot(LATER_BOOT), short)
        .await
        .expect("the later boot takes the fence, and then dies");
    fence.check_once_for_test(&shared).await;
    assert!(fence.is_fenced());

    tokio::time::sleep(short + Duration::from_millis(200)).await;
    fence.check_once_for_test(&shared).await;
    assert_eq!(
        fence.diagnostics(),
        NodeFenceDiagnostics {
            phase: NodeFencePhase::Held,
            refreshes: 1,
            refresh_failures: 0,
            recoveries: 1,
        },
        "the fenced relay did not recover once the holder's fence had lapsed"
    );
    assert_eq!(
        shared
            .refresh_node_fence(&boot("boot-third"), NODE_FENCE_TTL)
            .await
            .expect("fence read"),
        NodeFenceState::Fenced,
        "the recovered relay does not hold the fence"
    );
}

/// A relay that took no fence (a library caller) is still refused by
/// another process's fence and latches like any other, but it never writes:
/// its check is a read.  While the fence names another boot it stays
/// fenced; once the holder deletes its fence it is confirmed, and no fence
/// exists afterwards.
#[tokio::test]
async fn m6c40_a_relay_that_takes_no_fence_recovers_by_reading_and_never_writes_one() {
    let shared: SharedCatalog = Arc::new(MemoryCatalog::new());
    let passive = NodeFence::new(INCARNATION, NODE_ID, EARLIER_BOOT);
    assert!(!passive.takes_fence());
    shared
        .establish_node_fence(&boot(LATER_BOOT), NODE_FENCE_TTL)
        .await
        .expect("a served relay of the node takes the fence");
    // Not fenced yet: it has been refused nothing, and it does not look.
    passive.check_once(&shared).await;
    assert!(!passive.is_fenced());
    assert!(passive.observe_refusal(
        &tunnel_catalog::CatalogError::Conflict(tunnel_catalog::NODE_FENCED),
        NodeFenceEvidence::Claim
    ));
    passive.check_once(&shared).await;
    assert!(passive.is_fenced(), "the holder's fence is still there");

    assert!(
        shared
            .clear_node_fence(&boot(LATER_BOOT))
            .await
            .expect("the holder stops")
    );
    passive.check_once(&shared).await;
    assert!(!passive.is_fenced());
    assert_eq!(passive.diagnostics().recoveries, 1);
    // It wrote nothing: any boot still finds the fence free to take, and
    // the passive relay has nothing to release.
    assert!(!passive.release(&shared).await);
    assert_eq!(
        shared
            .refresh_node_fence(&boot("boot-third"), NODE_FENCE_TTL)
            .await
            .expect("fence read"),
        NodeFenceState::Held,
        "a relay that takes no fence wrote one"
    );
}

/// The restart in place.  The earlier boot owns the device and is still
/// running (the hardest predecessor: one that was not killed).  The later
/// boot takes the fence and the device registers with it at once, with the
/// earlier boot's record still live.  The earlier boot then learns it is
/// fenced from its fence refresh: it ends its session with the typed reason
/// inside the bound, reports not ready, refuses a registration, and leaves
/// both the record and the fence to the later boot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m6c40_a_restarted_node_takes_its_device_at_once_and_the_earlier_process_fails_closed() {
    let (catalog, tenant_id, device_id) = seeded_catalog().await;
    let shared: SharedCatalog = Arc::new(catalog.clone());
    let earlier = Process::start(&catalog, EARLIER_BOOT, OWNER_LEASE).await;
    let (mut earlier_control, _data) = earlier.register_with_data(&catalog, device_id).await;
    assert_eq!(
        owner_boot(&catalog, tenant_id, device_id).await.as_deref(),
        Some(EARLIER_BOOT)
    );

    let later = Process::start(&catalog, LATER_BOOT, OWNER_LEASE).await;
    let started = std::time::Instant::now();
    let _later_control = later
        .register(&catalog, device_id)
        .await
        .expect("the later boot takes its node's device without waiting for the lease");
    let recovered = started.elapsed();
    assert!(
        recovered < Duration::from_secs(2),
        "the takeover took {recovered:?}; the owner lease is {OWNER_LEASE:?}"
    );
    assert_eq!(
        owner_boot(&catalog, tenant_id, device_id).await.as_deref(),
        Some(LATER_BOOT)
    );

    // The earlier boot has not looked yet: it is still ready and still
    // holds its session.
    let checks = |process: &Process| crate::health::ReadinessChecks {
        drain: None,
        authority: None,
        clock: None,
        node_fence: Some(Arc::clone(&process.fence)),
    };
    assert!(crate::health::relay_ready(None, &checks(&earlier)));
    assert_eq!(earlier.live_sessions().await, 1);

    earlier.fence.check_once(&shared).await;
    assert!(earlier.fence.is_fenced());
    assert!(
        !crate::health::relay_ready(None, &checks(&earlier)),
        "a fenced relay must not be ready"
    );
    assert!(crate::health::relay_ready(None, &checks(&later)));
    let (code, closed) = rejection_within(&mut earlier_control, FENCED_CLOSE_BOUND).await;
    assert!(
        closed,
        "the fenced relay kept its device session past {FENCED_CLOSE_BOUND:?}"
    );
    assert_eq!(code.as_deref(), Some(NODE_FENCED));
    assert_eq!(earlier.live_sessions().await, 0);
    assert_eq!(earlier.relay.node_fence().phase(), NodeFencePhase::Fenced);

    // It refuses the device, untyped, and claims nothing.
    let refused = earlier.register(&catalog, device_id).await;
    assert!(
        matches!(&refused, Err(RelayError::Catalog(message)) if message == NODE_FENCED_REFUSAL),
        "a fenced relay admitted a registration: {:?}",
        refused.as_ref().map(|_| ()).map_err(ToString::to_string)
    );

    // The release the closed session queued is refused by the catalog; the
    // later boot's record and fence are untouched, and its session lives.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        owner_boot(&catalog, tenant_id, device_id).await.as_deref(),
        Some(LATER_BOOT),
        "the fenced relay released or replaced its successor's owner record"
    );
    assert_eq!(
        shared
            .read_node_fence(&boot(EARLIER_BOOT))
            .await
            .expect("fence read"),
        NodeFenceState::Fenced,
        "the fence no longer names the later boot"
    );
    assert_eq!(later.live_sessions().await, 1);
    assert!(!later.fence.is_fenced());

    // The later process stops in order: its sessions close, its owner
    // record is released, and it gives the fence back
    // (`RunningRelay::shutdown` does this; these processes are bare
    // actors).  The earlier process, still running and fenced, is the
    // node's only process again.  Its next check takes the free fence, it is
    // ready, and the device registers with it.
    let later_fence = Arc::clone(&later.fence);
    later.shutdown().await;
    assert!(later_fence.release(&shared).await);
    assert_eq!(owner_boot(&catalog, tenant_id, device_id).await, None);
    earlier.fence.check_once(&shared).await;
    assert!(
        !earlier.fence.is_fenced(),
        "the fenced relay did not recover after the holder stopped and released its fence"
    );
    assert_eq!(earlier.fence.diagnostics().recoveries, 1);
    assert!(crate::health::relay_ready(None, &checks(&earlier)));
    let _recovered_control = earlier
        .register(&catalog, device_id)
        .await
        .expect("the recovered relay admits the device again");
    assert_eq!(
        owner_boot(&catalog, tenant_id, device_id).await.as_deref(),
        Some(EARLIER_BOOT)
    );
    assert_eq!(earlier.live_sessions().await, 1);
    earlier.shutdown().await;
}

/// A relay whose fence refresh never runs still learns from the catalog's
/// refusal of its next lease renewal (due after a third of the lease) and
/// ends the session with the typed reason, not `OWNER_FENCED`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m6c40_a_refused_renewal_fences_the_relay_and_ends_the_session() {
    let (catalog, _tenant_id, device_id) = seeded_catalog().await;
    let shared: SharedCatalog = Arc::new(catalog.clone());
    // A data socket needs more of the lease left than its safety margin.
    let lease = 2 * crate::actor::OWNER_LEASE_SAFETY_MARGIN;
    let earlier = Process::start(&catalog, EARLIER_BOOT, lease).await;
    let (mut control, _data) = earlier.register_with_data(&catalog, device_id).await;
    shared
        .establish_node_fence(&boot(LATER_BOOT), NODE_FENCE_TTL)
        .await
        .expect("a later boot takes the fence");
    assert!(!earlier.fence.is_fenced(), "nothing has told it yet");

    // lease / 3, a maintenance tick to start the round, one to apply it.
    let (code, closed) = rejection_within(&mut control, lease / 3 + FENCED_CLOSE_BOUND).await;
    assert!(closed, "the refused renewal did not end the session");
    assert_eq!(code.as_deref(), Some(NODE_FENCED));
    assert!(earlier.fence.is_fenced());
    earlier.shutdown().await;
}

/// A relay with no session and no refresh learns from the catalog's refusal
/// of its next claim: the device is refused untyped (so it retries and
/// reaches the newer process), nothing is claimed, and the relay is fenced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m6c40_a_refused_claim_fences_the_relay_and_claims_nothing() {
    let (catalog, tenant_id, device_id) = seeded_catalog().await;
    let shared: SharedCatalog = Arc::new(catalog.clone());
    let earlier = Process::start(&catalog, EARLIER_BOOT, OWNER_LEASE).await;
    shared
        .establish_node_fence(&boot(LATER_BOOT), NODE_FENCE_TTL)
        .await
        .expect("a later boot takes the fence");

    let refused = earlier.register(&catalog, device_id).await;
    assert!(
        matches!(&refused, Err(RelayError::Catalog(message)) if message == NODE_FENCED_REFUSAL),
        "the fenced claim was not refused as fenced: {:?}",
        refused.as_ref().map(|_| ()).map_err(ToString::to_string)
    );
    assert!(earlier.fence.is_fenced());
    assert_eq!(owner_boot(&catalog, tenant_id, device_id).await, None);
    assert_eq!(earlier.live_sessions().await, 0);
    earlier.shutdown().await;
}

/// The owner release a fenced relay queued is answered by the catalog, and
/// the answer is final: the cleanup worker counts it settled and does not
/// retry it for the life of the process.  Nothing was released.
#[tokio::test]
async fn m6c40_a_fenced_release_is_settled_and_releases_nothing() {
    let (catalog, tenant_id, device_id) = seeded_catalog().await;
    let shared: SharedCatalog = Arc::new(catalog.clone());
    shared
        .establish_node_fence(&boot(EARLIER_BOOT), NODE_FENCE_TTL)
        .await
        .expect("the earlier boot takes the fence");
    let claim = shared
        .claim_owner(&tunnel_catalog::OwnerClaimRequest {
            deployment_incarnation: INCARNATION.to_owned(),
            tenant_id,
            device_id,
            node_id: NODE_ID.to_owned(),
            boot_id: EARLIER_BOOT.to_owned(),
            session_id: "c40-session".to_owned(),
            lease_expires_at: Utc::now() + ChronoDuration::seconds(30),
        })
        .await
        .expect("the earlier boot claims");
    shared
        .establish_node_fence(&boot(LATER_BOOT), NODE_FENCE_TTL)
        .await
        .expect("the later boot takes the fence");
    assert!(
        crate::actor::release_owner_bounded(&shared, &claim.token).await,
        "a fenced release must be settled, not left for the cleanup worker to retry"
    );
    assert_eq!(
        owner_boot(&catalog, tenant_id, device_id).await.as_deref(),
        Some(EARLIER_BOOT),
        "the refused release removed the record"
    );
}
