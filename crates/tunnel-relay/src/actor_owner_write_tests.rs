//! M7-C63 / EC-020: a lost owner-write reply keeps the session unready.
//!
//! docs/cluster.md: "An unknown acquire/renew result leaves the actor unready
//! for dispatch. It can read back its exact token while sufficient verified
//! lease lifetime remains; it must not assume success or acquire a competing
//! token under another identity."  The catalog reports a lost reply after
//! dispatch as `CatalogError::WriteOutcomeUnknown`; the actor must then refuse
//! dispatch and admission for that session, never replay the renewal, and
//! reconcile only through a fresh authoritative owner read.

use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use tokio::sync::{mpsc, oneshot};
use tunnel_catalog::{
    AttachmentTicket, AttachmentTicketConsumeRequest, AttachmentTicketIssueRequest,
    AuthenticatedConsumer, Catalog, CatalogError, CatalogFixture, ConsumedAttachmentTicket,
    DeviceChangeMark, DeviceChanges, DeviceIdentity, DeviceListFilter, DeviceSummary,
    GrantSnapshot, GrantSpec, MemoryCatalog, OwnerClaim, OwnerClaimRequest, OwnerToken,
    PermissionSet, SharedCatalog, SignedMembershipRecord, UnknownWriteCause,
};
use uuid::Uuid;

use super::stream_identity_tests::{admitted_control_actor, shared_device_fixture};
use super::{
    AUTHORITY_UNAVAILABLE, Command, DispatchRequest, EchoOutcome, MaintenanceAuthorityCategory,
    MaintenanceAuthorityFailure, MaintenanceAuthorityOperation, RelayActor, SessionKey,
    maintenance_authority_category,
};

/// The owner lease the fixture claims and the actor is configured with.
const OWNER_LEASE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OwnerReadMode {
    /// Answer from the real memory catalog.
    Authoritative,
    /// The read itself fails (authority unreachable).
    /// An answer that is no owner record.
    Garbled,
    Fail,
    /// The authority reports no owner at all.
    Absent,
    /// The read gets no answer in time.
    TimeOut,
    StallRetry,
}

impl OwnerReadMode {
    fn from_discriminant(value: u8) -> Self {
        [
            Self::Authoritative,
            Self::Fail,
            Self::Garbled,
            Self::Absent,
            Self::TimeOut,
            Self::StallRetry,
        ]
        .into_iter()
        .find(|mode| *mode as u8 == value)
        .expect("a stored owner read mode")
    }
}

/// A memory catalog whose owner renewal can lose its reply after committing
/// and whose owner read can be steered, with every owner-affecting call
/// counted so replay is observable.
pub(super) struct LostReplyCatalog {
    inner: MemoryCatalog,
    lose_renew_reply: AtomicBool,
    /// The next claims commit and report an unknown outcome.
    lose_claim_replies: AtomicUsize,
    claim_calls: AtomicUsize,
    renew_calls: AtomicUsize,
    pub(super) current_owner_calls: AtomicUsize,
    /// An [`OwnerReadMode`] discriminant.
    owner_read: AtomicU8,
    /// The authority is away for owner releases: each one fails.
    release_away: AtomicBool,
    /// How long the authority takes for one, in ms.
    release_takes: AtomicU64,
    release_calls: AtomicUsize,
    /// Device lookups get no answer until `lookups_go`.
    lookups_hang: AtomicBool,
    lookups_go: tokio::sync::Notify,
    lookup_calls: AtomicUsize,
    /// Those that wait now.
    lookups_waiting: AtomicUsize,
    /// The device change number; 0 for a catalog that has none.
    change_number: AtomicU64,
    /// Whether its last step names the device of [`Fixture`].
    change_named: AtomicBool,
    /// The number gets no answer.
    changes_hang: AtomicBool,
}

impl LostReplyCatalog {
    fn new() -> Self {
        Self::over(MemoryCatalog::new())
    }

    pub(super) fn over(inner: MemoryCatalog) -> Self {
        Self {
            inner,
            lose_renew_reply: AtomicBool::new(false),
            lose_claim_replies: AtomicUsize::new(0),
            claim_calls: AtomicUsize::new(0),
            renew_calls: AtomicUsize::new(0),
            current_owner_calls: AtomicUsize::new(0),
            owner_read: AtomicU8::new(OwnerReadMode::Authoritative as u8),
            release_away: AtomicBool::new(false),
            release_takes: AtomicU64::new(0),
            release_calls: AtomicUsize::new(0),
            lookups_hang: AtomicBool::new(false),
            lookups_go: tokio::sync::Notify::new(),
            lookup_calls: AtomicUsize::new(0),
            lookups_waiting: AtomicUsize::new(0),
            change_number: AtomicU64::new(0),
            change_named: AtomicBool::new(false),
            changes_hang: AtomicBool::new(false),
        }
    }

    pub(super) fn set_owner_read(&self, mode: OwnerReadMode) {
        self.owner_read.store(mode as u8, Ordering::Release);
    }
}

#[async_trait]
impl Catalog for LostReplyCatalog {
    /// The node boot fence (M6-C40) is the inner catalog's.
    async fn establish_node_fence(
        &self,
        boot: &tunnel_catalog::RelayBeacon,
        ttl: std::time::Duration,
    ) -> std::result::Result<(), tunnel_catalog::CatalogError> {
        self.inner.establish_node_fence(boot, ttl).await
    }

    async fn refresh_node_fence(
        &self,
        boot: &tunnel_catalog::RelayBeacon,
        ttl: std::time::Duration,
    ) -> std::result::Result<tunnel_catalog::NodeFenceState, tunnel_catalog::CatalogError> {
        self.inner.refresh_node_fence(boot, ttl).await
    }

    async fn read_node_fence(
        &self,
        boot: &tunnel_catalog::RelayBeacon,
    ) -> std::result::Result<tunnel_catalog::NodeFenceState, tunnel_catalog::CatalogError> {
        self.inner.read_node_fence(boot).await
    }

    async fn clear_node_fence(
        &self,
        boot: &tunnel_catalog::RelayBeacon,
    ) -> std::result::Result<bool, tunnel_catalog::CatalogError> {
        self.inner.clear_node_fence(boot).await
    }

    async fn resolve_device(
        &self,
        spki_fingerprint: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceIdentity>, CatalogError> {
        self.lookup_calls.fetch_add(1, Ordering::AcqRel);
        if self.lookups_hang.load(Ordering::Acquire) {
            struct Gone<'a>(&'a AtomicUsize);
            impl Drop for Gone<'_> {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::AcqRel);
                }
            }
            self.lookups_waiting.fetch_add(1, Ordering::AcqRel);
            let _gone = Gone(&self.lookups_waiting);
            self.lookups_go.notified().await;
        }
        self.inner.resolve_device(spki_fingerprint, at).await
    }

    async fn device_changes(
        &self,
        after: Option<&DeviceChangeMark>,
    ) -> Result<Option<DeviceChanges>, CatalogError> {
        if self.changes_hang.load(Ordering::Acquire) {
            std::future::pending::<()>().await;
        }
        let number = self.change_number.load(Ordering::Acquire);
        let known = after.map(|after| after.number);
        let named = self.change_named.load(Ordering::Acquire);
        // The device of `shared_device_fixture`.
        let device = (Uuid::from_u128(1), Uuid::from_u128(21));
        Ok((number > 0).then(|| DeviceChanges {
            mark: DeviceChangeMark {
                redis_run: "run".into(),
                number,
            },
            devices: match known {
                Some(known) if known == number => Some(vec![]),
                Some(_) if named => Some(vec![device]),
                _ => None,
            },
            more: false,
        }))
    }

    async fn resolve_consumer(
        &self,
        issuer: &str,
        subject: &str,
        tenant_id: Option<Uuid>,
    ) -> Result<Option<AuthenticatedConsumer>, CatalogError> {
        self.inner
            .resolve_consumer(issuer, subject, tenant_id)
            .await
    }

    async fn authorize(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        read_started_at: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Result<Option<GrantSnapshot>, CatalogError> {
        self.inner
            .authorize(principal, device_id, service_id, read_started_at, at)
            .await
    }

    async fn list_devices_filtered(
        &self,
        principal: &AuthenticatedConsumer,
        filter: &DeviceListFilter,
        at: DateTime<Utc>,
    ) -> Result<Vec<DeviceSummary>, CatalogError> {
        self.inner
            .list_devices_filtered(principal, filter, at)
            .await
    }

    async fn upsert_grant(&self, spec: &GrantSpec) -> Result<GrantSnapshot, CatalogError> {
        self.inner.upsert_grant(spec).await
    }

    async fn revoke_grant(
        &self,
        tenant_id: Uuid,
        principal_id: Uuid,
        device_id: Uuid,
        service_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        self.inner
            .revoke_grant(tenant_id, principal_id, device_id, service_id, at)
            .await
    }

    async fn revoke_device(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        self.inner.revoke_device(tenant_id, device_id, at).await
    }

    async fn revoke_credential(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        credential_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        self.inner
            .revoke_credential(tenant_id, device_id, credential_id, at)
            .await
    }

    async fn seed_fixture(&self, fixture: &CatalogFixture) -> Result<(), CatalogError> {
        self.inner.seed_fixture(fixture).await
    }

    async fn claim_owner(&self, request: &OwnerClaimRequest) -> Result<OwnerClaim, CatalogError> {
        self.claim_calls.fetch_add(1, Ordering::AcqRel);
        let claim = self.inner.claim_owner(request).await?;
        let lost =
            self.lose_claim_replies
                .try_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                    left.checked_sub(1)
                });
        if lost.is_ok() {
            return Err(CatalogError::WriteOutcomeUnknown(
                UnknownWriteCause::ReplyTimeout,
            ));
        }
        Ok(claim)
    }

    async fn renew_owner(
        &self,
        token: &OwnerToken,
        lease_expires_at: DateTime<Utc>,
    ) -> Result<bool, CatalogError> {
        self.renew_calls.fetch_add(1, Ordering::AcqRel);
        // The write commits on the authority either way; only the reply is
        // withheld, exactly like the severing-proxy Redis regression.
        let renewed = self.inner.renew_owner(token, lease_expires_at).await?;
        if self.lose_renew_reply.load(Ordering::Acquire) {
            return Err(CatalogError::WriteOutcomeUnknown(
                UnknownWriteCause::ConnectionLost,
            ));
        }
        Ok(renewed)
    }

    async fn release_owner(&self, token: &OwnerToken) -> Result<bool, CatalogError> {
        self.release_calls.fetch_add(1, Ordering::AcqRel);
        let takes = Duration::from_millis(self.release_takes.load(Ordering::Acquire));
        if !takes.is_zero() {
            tokio::time::sleep(takes).await;
        }
        if self.release_away.load(Ordering::Acquire) {
            return Err(CatalogError::Database(
                std::io::Error::from(std::io::ErrorKind::ConnectionReset).into(),
            ));
        }
        self.inner.release_owner(token).await
    }

    async fn current_owner(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<Option<OwnerClaim>, CatalogError> {
        let prior = self.current_owner_calls.fetch_add(1, Ordering::AcqRel);
        let mode = OwnerReadMode::from_discriminant(self.owner_read.load(Ordering::Acquire));
        match mode {
            OwnerReadMode::Authoritative => {
                self.inner.current_owner(tenant_id, device_id, at).await
            }
            OwnerReadMode::Fail => Err(CatalogError::Database(
                std::io::Error::from(std::io::ErrorKind::ConnectionReset).into(),
            )),
            OwnerReadMode::Garbled => Err(CatalogError::Serialization("not an owner".into())),
            OwnerReadMode::Absent => Ok(None),
            OwnerReadMode::StallRetry if prior > 0 => {
                tokio::time::sleep(Duration::from_secs(5)).await;
                self.inner.current_owner(tenant_id, device_id, at).await
            }
            OwnerReadMode::TimeOut | OwnerReadMode::StallRetry => Err(CatalogError::Database(
                std::io::Error::from(std::io::ErrorKind::TimedOut).into(),
            )),
        }
    }

    async fn issue_attachment_ticket(
        &self,
        request: &AttachmentTicketIssueRequest,
    ) -> Result<AttachmentTicket, CatalogError> {
        self.inner.issue_attachment_ticket(request).await
    }

    async fn consume_attachment_ticket(
        &self,
        request: &AttachmentTicketConsumeRequest,
    ) -> Result<ConsumedAttachmentTicket, CatalogError> {
        self.inner.consume_attachment_ticket(request).await
    }

    async fn read_signed_membership(&self) -> Result<Option<SignedMembershipRecord>, CatalogError> {
        self.inner.read_signed_membership().await
    }
}

struct Fixture {
    actor: RelayActor,
    catalog: Arc<LostReplyCatalog>,
    key: SessionKey,
    claim: OwnerClaim,
    service_id: Uuid,
    principal_id: Uuid,
    _control_rx: mpsc::Receiver<super::ControlOutbound>,
    _data_rx: mpsc::Receiver<super::DataOutbound>,
}

/// An admitted session whose owner token is really claimed in the catalog,
/// with a live data channel so the dispatch gate is the only thing that can
/// refuse a consumer, and a lease renewal that is due on the next tick.
async fn owned_session_fixture(session_id: &str) -> Fixture {
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = Arc::new(LostReplyCatalog::new());
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed owner-write fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve owner-write identity")
        .expect("owner-write identity present");
    let claim = catalog
        .claim_owner(&OwnerClaimRequest {
            deployment_incarnation: "test-incarnation".to_owned(),
            tenant_id,
            device_id,
            node_id: "test-node".to_owned(),
            boot_id: "test-boot".to_owned(),
            session_id: session_id.to_owned(),
            lease_expires_at: Utc::now()
                + ChronoDuration::from_std(OWNER_LEASE).expect("owner lease"),
        })
        .await
        .expect("claim the session owner");
    let key = SessionKey {
        tenant_id,
        device_id,
        session_id: session_id.to_owned(),
        epoch: claim.token.epoch,
    };
    let (mut actor, registration) = admitted_control_actor(identity, key.clone());
    actor.catalog = Arc::clone(&catalog) as SharedCatalog;
    actor.options.owner_lease = OWNER_LEASE;
    let (data_tx, data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let owner_lease = OWNER_LEASE;
    {
        let session = actor
            .sessions
            .get_mut(&key.scope())
            .expect("admitted session");
        assert_eq!(
            session.owner, claim.token,
            "the session owns its claimed token"
        );
        session.attach_data_for_test(data_tx);
        // Renewal is due: the lease is a third consumed plus a margin.
        session.last_lease_renewal = Instant::now()
            .checked_sub(owner_lease / 3 + Duration::from_secs(1))
            .expect("renewal-due anchor");
    }
    Fixture {
        actor,
        catalog,
        key,
        claim,
        service_id: fixture.services[0].service_id,
        principal_id: fixture.grants[0].principal_id,
        _control_rx: registration.rx,
        _data_rx: data_rx,
    }
}

/// One maintenance round: the tick starts the background authority work and
/// the resulting command is handled by the actor.
async fn maintenance_round(actor: &mut RelayActor) {
    let result = maintenance_result(actor).await;
    actor.handle(result).await;
}

/// Stop just before delivery so a test can hold the catalog result across expiry.
async fn maintenance_result(actor: &mut RelayActor) -> Command {
    actor.tick().await;
    loop {
        let command = tokio::time::timeout(Duration::from_secs(5), actor.rx.recv())
            .await
            .expect("maintenance must report within its bound")
            .expect("command channel remains open");
        // The round's other answer, which comes in any order.
        if !matches!(command, Command::DeviceChanges { .. }) {
            return command;
        }
        actor.handle(command).await;
    }
}

/// Attempt a consumer dispatch and return the immediate gate outcome, if any.
async fn dispatch_outcome(fixture: &mut Fixture) -> Option<EchoOutcome> {
    let now = Utc::now();
    let (response_tx, mut response_rx) = oneshot::channel();
    let consumer = AuthenticatedConsumer {
        tenant_id: fixture.key.tenant_id,
        principal_id: fixture.principal_id,
    };
    fixture
        .actor
        .dispatch_echo(DispatchRequest {
            consumer: consumer.clone(),
            device_id: fixture.key.device_id,
            service_id: fixture.service_id,
            grant: GrantSnapshot {
                tenant_id: fixture.key.tenant_id,
                principal_id: fixture.principal_id,
                device_id: fixture.key.device_id,
                service_id: fixture.service_id,
                revision: 1,
                permissions: PermissionSet {
                    operations: BTreeSet::from(["echo:invoke".to_owned()]),
                },
                constraints: serde_json::json!({}),
                valid_until: now + ChronoDuration::minutes(1),
                read_started_at: now,
            },
            body: b"ping".to_vec(),
            consumer_expires_at: now + ChronoDuration::minutes(1),
            response: response_tx,
        })
        .await;
    response_rx.try_recv().ok()
}

/// Two completed attempts whose original deadlines coincide. Establish the
/// process origin before pausing the per-test Tokio clock.
async fn journal_fixture() -> (Fixture, u64) {
    use super::stream_identity_tests::{session_attempt, test_rotation_runtime};

    let mut fixture = owned_session_fixture("idle-journal").await;
    let _ = super::monotonic_millis();
    tokio::time::pause();
    let start = tokio::time::Instant::now().into_std();
    let deadline = super::runtime::monotonic_millis_at(start) + 1;
    let owner = super::runtime::owner_id(&fixture.claim.token);
    let session = fixture.actor.session_mut(&fixture.key).unwrap();
    session.profile = super::RuntimeProfile::M2;
    let mut active = session_attempt(&fixture.key, &owner, "next", 3);
    active.old_connection_id.clone_from(&session.connection_id);
    let mut rotation = test_rotation_runtime(0, active, deadline);
    let mut first = session_attempt(&fixture.key, &owner, "first", 1);
    let mut second = session_attempt(&fixture.key, &owner, "second", 2);
    first
        .new_connection_id
        .clone_from(&second.old_connection_id);
    second.new_connection_id.clone_from(&session.connection_id);
    for attempt in [first, second] {
        rotation.journal =
            tunnel_protocol::control_journal::ControlJournal::new(1, 1024, 0, deadline).unwrap();
        rotation.journal.observe("retired", b"request", 0).unwrap();
        rotation.journal.complete("retired", b"reply", 0).unwrap();
        rotation.attempt = Some(attempt);
        assert!(RelayActor::retain_rotation_tombstone(&mut rotation));
    }
    rotation.attempt = None;
    rotation.attempt_deadline_ms = None;
    session.rotation = Some(rotation);
    session.generation = 3;
    let data_tx = session.active_carrier.as_ref().unwrap().tx.clone();
    session.attach_data_for_test(data_tx);
    (fixture, deadline)
}

fn archived_generations(fixture: &Fixture) -> Vec<u64> {
    let session = fixture.actor.session_for(&fixture.key).unwrap();
    session
        .rotation
        .as_ref()
        .unwrap()
        .tombstones
        .iter()
        .map(|entry| {
            assert!(entry.journal.used_bytes() > 0);
            entry.attempt.old_generation
        })
        .collect()
}

/// Dispatch through the real tick and memory catalog. Substitute only the
/// request instant, since Tokio's paused clock does not move std::Instant.
async fn journal_renewal(fixture: &mut Fixture, asked: Instant) -> Command {
    let mut result = maintenance_result(&mut fixture.actor).await;
    let Command::MaintenanceResult {
        key,
        renewed: Some((started, _)),
        ..
    } = &mut result
    else {
        panic!("expected a renewal");
    };
    assert_eq!(key, &fixture.key);
    *started = asked;
    result
}

#[tokio::test]
async fn idle_journal_reclaim_delayed_confirmation_uses_the_request_time() {
    let (mut fixture, deadline) = journal_fixture().await;
    let asked = tokio::time::Instant::now().into_std();
    assert_eq!(super::runtime::monotonic_millis_at(asked), deadline - 1);
    let result = journal_renewal(&mut fixture, asked).await;
    tokio::time::advance(Duration::from_millis(2)).await;
    let delivered = super::runtime::monotonic_millis_at(tokio::time::Instant::now().into_std());
    assert_eq!(delivered, deadline + 1);
    fixture.actor.handle(result).await;
    assert_eq!(archived_generations(&fixture), [1, 2]);
    let session = fixture.actor.session_mut(&fixture.key).unwrap();
    assert_eq!(session.last_lease_renewal, asked);
    // Physical retention must not extend replay.
    let rotation = session.rotation.as_mut().unwrap();
    assert_eq!(
        rotation.tombstones[0]
            .journal
            .response("retired", delivered),
        Err(tunnel_protocol::control_journal::JournalError::Expired)
    );
}

async fn lost_journal_renewal() -> Fixture {
    let (mut fixture, deadline) = journal_fixture().await;
    tokio::time::advance(Duration::from_millis(2)).await;
    let asked = tokio::time::Instant::now().into_std();
    assert_eq!(super::runtime::monotonic_millis_at(asked), deadline + 1);
    let before = fixture
        .actor
        .session_for(&fixture.key)
        .unwrap()
        .last_lease_renewal;
    fixture
        .catalog
        .lose_renew_reply
        .store(true, Ordering::Release);
    let lost = journal_renewal(&mut fixture, asked).await;
    fixture.actor.handle(lost).await;
    let session = fixture.actor.session_for(&fixture.key).unwrap();
    assert_eq!(
        session.lease_maintenance.unknown().unwrap().cause,
        Some(UnknownWriteCause::ConnectionLost)
    );
    assert!(session.lease_maintenance.blocks_admission());
    assert_eq!(session.last_lease_renewal, before);
    assert_eq!(
        fixture.catalog.current_owner_calls.load(Ordering::Acquire),
        0
    );
    assert_eq!(archived_generations(&fixture), [1, 2]);
    fixture
        .catalog
        .lose_renew_reply
        .store(false, Ordering::Release);
    fixture
}

#[tokio::test]
async fn idle_journal_reclaim_owner_readback_keeps_expired_replies() {
    let mut fixture = lost_journal_renewal().await;
    maintenance_round(&mut fixture.actor).await;
    let session = fixture.actor.session_for(&fixture.key).unwrap();
    assert!(!session.lease_maintenance.blocks_admission());
    assert!(!session.lease_maintenance.is_in_flight());
    assert_eq!(session.owner, fixture.claim.token);
    assert_eq!(
        fixture.catalog.current_owner_calls.load(Ordering::Acquire),
        1
    );
    assert_eq!(fixture.catalog.renew_calls.load(Ordering::Acquire), 1);
    assert_eq!(archived_generations(&fixture), [1, 2]);
}

#[tokio::test]
async fn idle_journal_reclaim_next_confirmed_renewal_drops_only_one() {
    let mut fixture = lost_journal_renewal().await;
    maintenance_round(&mut fixture.actor).await;
    assert_eq!(archived_generations(&fixture), [1, 2]);
    // Make the next ordinary renewal due on the actor's std clock too.
    let session = fixture.actor.session_mut(&fixture.key).unwrap();
    assert!(!session.lease_maintenance.blocks_admission());
    session.last_lease_renewal -= OWNER_LEASE / 3;
    tokio::time::advance(OWNER_LEASE / 3).await;
    let asked = tokio::time::Instant::now().into_std();
    let confirmed = journal_renewal(&mut fixture, asked).await;
    fixture.actor.handle(confirmed).await;
    let session = fixture.actor.session_for(&fixture.key).unwrap();
    assert_eq!(session.last_lease_renewal, asked);
    assert_eq!(
        fixture.catalog.current_owner_calls.load(Ordering::Acquire),
        1
    );
    assert_eq!(fixture.catalog.renew_calls.load(Ordering::Acquire), 2);
    assert_eq!(fixture.actor.maintenance_in_flight, 0);
    let expected: &[u64] = if cfg!(feature = "idle-journal-reclaim") {
        &[2]
    } else {
        &[1, 2]
    };
    assert_eq!(archived_generations(&fixture), expected);
}

#[test]
fn lost_reply_is_its_own_maintenance_category_with_a_payload_free_cause() {
    let error = CatalogError::WriteOutcomeUnknown(UnknownWriteCause::ReplyTimeout);
    assert_eq!(
        maintenance_authority_category(&error),
        MaintenanceAuthorityCategory::OutcomeUnknown
    );
    assert_eq!(
        MaintenanceAuthorityCategory::OutcomeUnknown.as_str(),
        "outcome_unknown"
    );
    let failure = MaintenanceAuthorityFailure::from_catalog(
        MaintenanceAuthorityOperation::RenewOwner,
        &error,
        Duration::from_millis(2_000),
    );
    assert_eq!(
        failure.category,
        MaintenanceAuthorityCategory::OutcomeUnknown
    );
    assert_eq!(failure.unknown_cause, Some(UnknownWriteCause::ReplyTimeout));
    let malformed = MaintenanceAuthorityFailure::from_catalog(
        MaintenanceAuthorityOperation::RenewOwner,
        &CatalogError::WriteOutcomeUnknown(UnknownWriteCause::InvalidReply),
        Duration::from_millis(1),
    );
    assert_eq!(
        malformed.category,
        MaintenanceAuthorityCategory::OutcomeUnknown
    );
    assert_eq!(
        malformed.unknown_cause,
        Some(UnknownWriteCause::InvalidReply)
    );
    assert_eq!(malformed.unknown_cause.unwrap().as_str(), "invalid_reply");
    assert_eq!(
        MaintenanceAuthorityOperation::CurrentOwner.as_str(),
        "current_owner"
    );
    // Definite failures never carry a lost-reply cause.
    let definite = MaintenanceAuthorityFailure::from_catalog(
        MaintenanceAuthorityOperation::RenewOwner,
        &CatalogError::StaleOwner,
        Duration::from_millis(1),
    );
    assert_eq!(definite.unknown_cause, None);
}

#[tokio::test]
async fn lost_renewal_reply_keeps_the_session_unready_without_replay_until_the_owner_is_read_back()
{
    let mut fixture = owned_session_fixture("owner-write-unknown").await;
    let key = fixture.key.clone();
    assert!(
        dispatch_outcome(&mut fixture).await.is_none(),
        "before the lost reply the owner is ready and the dispatch passes the gate"
    );
    fixture
        .catalog
        .lose_renew_reply
        .store(true, Ordering::Release);

    maintenance_round(&mut fixture.actor).await;

    let session = fixture
        .actor
        .sessions
        .get(&key.scope())
        .expect("a lost reply is not a failed authority: the session stays");
    assert!(!session.closed);
    let unknown = session
        .lease_maintenance
        .unknown()
        .expect("the session records the unknown owner write");
    assert_eq!(unknown.cause, Some(UnknownWriteCause::ConnectionLost));
    assert_eq!(fixture.catalog.renew_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        fixture.catalog.current_owner_calls.load(Ordering::Acquire),
        0,
        "the renewal round itself does not read the owner back"
    );
    assert!(
        fixture.actor.session_terminal_events.is_empty(),
        "no terminal event: the session is unready, not closed"
    );
    assert!(
        matches!(
            dispatch_outcome(&mut fixture).await,
            Some(EchoOutcome::Failure {
                code: "OWNER_AUTHORITY_UNKNOWN",
                execution: "not_dispatched",
            })
        ),
        "dispatch is refused while the owner write is unknown"
    );
    let snapshot = fixture.actor.snapshot();
    let session_snapshot = snapshot
        .sessions
        .iter()
        .find(|session| session.session_id == key.session_id)
        .expect("session snapshot");
    assert_eq!(
        session_snapshot.owner_write_unknown,
        Some("connection_lost"),
        "diagnostics surface the unknown owner write with its payload-free cause"
    );

    // The next round reads the owner back instead of renewing again.
    fixture
        .catalog
        .lose_renew_reply
        .store(false, Ordering::Release);
    maintenance_round(&mut fixture.actor).await;

    let session = fixture
        .actor
        .sessions
        .get(&key.scope())
        .expect("the reconciled session stays live");
    assert!(
        session.lease_maintenance.unknown().is_none(),
        "the authoritative read confirmed the exact token and cleared the unknown state"
    );
    assert_eq!(
        fixture.catalog.renew_calls.load(Ordering::Acquire),
        1,
        "the lost-reply renewal is never replayed"
    );
    assert_eq!(
        fixture.catalog.current_owner_calls.load(Ordering::Acquire),
        1
    );
    assert!(
        session.last_lease_renewal.elapsed() < Duration::from_secs(5),
        "the local lease clock is re-anchored on the lease the lost write committed"
    );
    let reconciled = fixture
        .catalog
        .current_owner(key.tenant_id, key.device_id, Utc::now())
        .await
        .expect("owner read")
        .expect("owner present");
    assert_eq!(reconciled.token, fixture.claim.token);
    assert!(
        reconciled.lease_expires_at > fixture.claim.lease_expires_at,
        "the lost-reply renewal did commit on the authority"
    );
    assert!(
        !matches!(
            dispatch_outcome(&mut fixture).await,
            Some(EchoOutcome::Failure {
                code: "OWNER_AUTHORITY_UNKNOWN",
                ..
            })
        ),
        "dispatch is admitted again once the owner state is confirmed"
    );
    assert!(fixture.actor.session_terminal_events.is_empty());
}

#[tokio::test]
async fn failed_owner_read_keeps_the_session_unready_until_the_confirmed_lease_runs_out() {
    let mut fixture = owned_session_fixture("owner-write-read-fails").await;
    let key = fixture.key.clone();
    let owner_lease = fixture.actor.options.owner_lease;
    fixture
        .catalog
        .lose_renew_reply
        .store(true, Ordering::Release);
    maintenance_round(&mut fixture.actor).await;
    assert!(
        fixture.actor.sessions[&key.scope()]
            .lease_maintenance
            .unknown()
            .is_some()
    );

    fixture.catalog.set_owner_read(OwnerReadMode::Fail);
    maintenance_round(&mut fixture.actor).await;
    let session = fixture
        .actor
        .sessions
        .get(&key.scope())
        .expect("an unreadable authority keeps the session while the confirmed lease lasts");
    assert!(
        session.lease_maintenance.unknown().is_some(),
        "the session stays unready until a read succeeds"
    );
    assert_eq!(fixture.catalog.renew_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        fixture.catalog.current_owner_calls.load(Ordering::Acquire),
        1
    );
    assert!(matches!(
        dispatch_outcome(&mut fixture).await,
        Some(EchoOutcome::Failure {
            code: "OWNER_AUTHORITY_UNKNOWN",
            ..
        })
    ));

    // The unknown write never extended the local lease clock.  Once the
    // last confirmed lease has run out the owner may be fenced elsewhere,
    // so the session closes explicitly rather than dispatching under it.
    fixture
        .actor
        .sessions
        .get_mut(&key.scope())
        .expect("session")
        .last_lease_renewal = Instant::now()
        .checked_sub(owner_lease)
        .expect("expired-lease anchor");
    fixture.actor.tick().await;
    assert!(
        !fixture.actor.sessions.contains_key(&key.scope()),
        "the confirmed lease ran out without a successful owner read"
    );
    assert_eq!(
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some(AUTHORITY_UNAVAILABLE)
    );
    assert_eq!(
        fixture.catalog.renew_calls.load(Ordering::Acquire),
        1,
        "no renewal replay even at lease expiry"
    );
}

#[tokio::test]
async fn owner_read_without_the_exact_token_fences_the_session() {
    let mut fixture = owned_session_fixture("owner-write-fenced").await;
    let key = fixture.key.clone();
    fixture
        .catalog
        .lose_renew_reply
        .store(true, Ordering::Release);
    maintenance_round(&mut fixture.actor).await;
    assert!(
        fixture.actor.sessions[&key.scope()]
            .lease_maintenance
            .unknown()
            .is_some()
    );

    fixture.catalog.set_owner_read(OwnerReadMode::Absent);
    maintenance_round(&mut fixture.actor).await;
    assert!(
        !fixture.actor.sessions.contains_key(&key.scope()),
        "an authority that no longer holds the exact token fences the session"
    );
    assert_eq!(
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("OWNER_FENCED")
    );
    assert_eq!(fixture.catalog.renew_calls.load(Ordering::Acquire), 1);
}

// ---- M6-C640: a settled idle session gets one bounded identity/owner
// confirmation after a short ResolveDevice timeout.  This is distinct from
// an uncertain owner renewal: no owner write is replayed and admission stays
// blocked until the exact owner token and identity have both been confirmed.

fn authority_failure(
    operation: MaintenanceAuthorityOperation,
    category: MaintenanceAuthorityCategory,
) -> MaintenanceAuthorityFailure {
    MaintenanceAuthorityFailure {
        operation,
        category,
        elapsed_ms: 1,
        unknown_cause: None,
    }
}

/// Put a fixture in the exact state of an ordinary maintenance round just
/// after its lease was confirmed.  The test owns the in-flight slot because
/// it injects the ordinary round's typed result directly.
fn eligible_identity_round(fixture: &mut Fixture) -> (Instant, DeviceIdentity) {
    let anchor = Instant::now();
    let identity = fixture
        .actor
        .sessions
        .get(&fixture.key.scope())
        .expect("identity-round session")
        .identity
        .clone();
    let session = fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("identity-round session");
    session.last_lease_renewal = anchor;
    session
        .lease_maintenance
        .on_event(super::LeaseEvent::RoundStarted)
        .expect("ordinary maintenance round starts");
    fixture.actor.maintenance_in_flight = 1;
    (anchor, identity)
}

async fn identity_recheck_command(actor: &mut RelayActor, key: &SessionKey) -> super::Command {
    let command = tokio::time::timeout(Duration::from_secs(5), actor.rx.recv())
        .await
        .expect("identity recheck must report within its bound")
        .expect("command channel remains open");
    assert!(matches!(
        &command,
        super::Command::HeldDevicesRead { group, .. }
            if matches!(&group[..], [held] if held.key == *key)
    ));
    command
}

#[tokio::test]
async fn identity_timeout_blocks_admission_and_rechecks_exact_owner_without_extending_lease() {
    let mut fixture = owned_session_fixture("identity-recheck-success").await;
    let key = fixture.key.clone();
    let (anchor, identity) = eligible_identity_round(&mut fixture);

    fixture
        .actor
        .finish_maintenance(
            key.clone(),
            None,
            Err(authority_failure(
                MaintenanceAuthorityOperation::ResolveDevice,
                MaintenanceAuthorityCategory::Timeout,
            )),
        )
        .await;

    let session = fixture
        .actor
        .sessions
        .get(&key.scope())
        .expect("a short identity timeout does not close a settled session");
    assert!(!session.closed);
    assert!(matches!(
        session.lease_maintenance,
        super::LeaseMaintenance::RecheckingIdentity { .. }
    ));
    assert!(session.lease_maintenance.blocks_admission());
    assert_eq!(session.owner, fixture.claim.token);
    assert_eq!(session.last_lease_renewal, anchor);
    assert_eq!(fixture.actor.maintenance_in_flight, 0);
    assert!(matches!(
        dispatch_outcome(&mut fixture).await,
        Some(EchoOutcome::Failure {
            code: super::AUTHORITY_UNAVAILABLE,
            execution: "not_dispatched",
            ..
        })
    ));
    assert_eq!(fixture.catalog.renew_calls.load(Ordering::Acquire), 0);
    assert_eq!(fixture.catalog.release_calls.load(Ordering::Acquire), 0);

    let command = identity_recheck_command(&mut fixture.actor, &key).await;
    assert_eq!(fixture.actor.maintenance_in_flight, 0);
    fixture.actor.handle(command).await;

    let session = fixture
        .actor
        .sessions
        .get(&key.scope())
        .expect("the exact owner and identity keep the session");
    assert!(!session.closed);
    assert!(matches!(
        session.lease_maintenance,
        super::LeaseMaintenance::Idle
    ));
    assert_eq!(
        session.owner, fixture.claim.token,
        "the owner token is exact"
    );
    assert_eq!(session.identity, identity, "the identity is exact");
    assert!(
        session.last_lease_renewal <= anchor,
        "the fresh owner read may shorten but never extend the local lease anchor"
    );
    assert_eq!(fixture.actor.maintenance_in_flight, 0);
    assert_eq!(fixture.catalog.renew_calls.load(Ordering::Acquire), 0);
    assert_eq!(fixture.catalog.release_calls.load(Ordering::Acquire), 0);
    assert!(fixture.actor.session_terminal_events.is_empty());
}

#[tokio::test]
async fn a_failed_or_absent_identity_recheck_owner_read_closes_without_retry() {
    for (label, mode, expected_reason) in [
        (
            "identity-recheck-read-garbled",
            OwnerReadMode::Garbled,
            AUTHORITY_UNAVAILABLE,
        ),
        (
            "identity-recheck-owner-absent",
            OwnerReadMode::Absent,
            "OWNER_FENCED",
        ),
    ] {
        let mut fixture = owned_session_fixture(label).await;
        let key = fixture.key.clone();
        eligible_identity_round(&mut fixture);
        fixture.catalog.set_owner_read(mode);
        fixture
            .actor
            .finish_maintenance(
                key.clone(),
                None,
                Err(authority_failure(
                    MaintenanceAuthorityOperation::ResolveDevice,
                    MaintenanceAuthorityCategory::Timeout,
                )),
            )
            .await;

        let command = identity_recheck_command(&mut fixture.actor, &key).await;
        fixture.actor.handle(command).await;
        assert!(
            !fixture.actor.sessions.contains_key(&key.scope()),
            "a failed or absent exact-owner read must close the session"
        );
        assert_eq!(
            fixture
                .actor
                .session_terminal_events
                .back()
                .map(|event| event.reason),
            Some(expected_reason)
        );
        assert_eq!(
            fixture.catalog.current_owner_calls.load(Ordering::Acquire),
            1
        );
        assert_eq!(fixture.catalog.renew_calls.load(Ordering::Acquire), 0);
        assert_eq!(
            fixture.catalog.release_calls.load(Ordering::Acquire),
            1,
            "only the terminal compare-release runs"
        );
        assert_eq!(fixture.actor.maintenance_in_flight, 0);
        assert!(fixture.actor.rx.try_recv().is_err());
    }
}

// ---- M6-C894: a Redis that doesn't answer for a while ends no idle session
// whose lease still has time.

fn timed_out(operation: MaintenanceAuthorityOperation) -> MaintenanceAuthorityFailure {
    authority_failure(operation, MaintenanceAuthorityCategory::Timeout)
}

/// Leave the lease of the session this long before its safe end.
fn leave_lease_time(fixture: &mut Fixture, left: Duration) {
    let lease = fixture
        .actor
        .options
        .owner_lease
        .checked_sub(super::OWNER_LEASE_SAFETY_MARGIN)
        .expect("a lease longer than its margin");
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("session")
        .last_lease_renewal = Instant::now()
        .checked_sub(lease.checked_sub(left).expect("less than the lease"))
        .expect("a clock older than the lease");
}

#[tokio::test]
async fn a_renewal_that_was_never_sent_is_tried_again_while_the_lease_lasts() {
    let mut fixture = owned_session_fixture("renewal-not-sent").await;
    let key = fixture.key.clone();
    let (_, identity) = eligible_identity_round(&mut fixture);
    leave_lease_time(&mut fixture, Duration::from_secs(5));
    let anchor = fixture.actor.sessions[&key.scope()].last_lease_renewal;
    let not_sent = Err(timed_out(MaintenanceAuthorityOperation::RenewOwner));
    let not_sent = Some((Instant::now(), not_sent));
    fixture
        .actor
        .finish_maintenance(key.clone(), not_sent, Ok(Some(identity.clone())))
        .await;
    let session = &fixture.actor.sessions[&key.scope()];
    assert_eq!(
        session.last_lease_renewal, anchor,
        "a renewal that never happened extends nothing"
    );
    assert_eq!(fixture.actor.maintenance_in_flight, 0);

    maintenance_round(&mut fixture.actor).await;
    assert_eq!(fixture.catalog.renew_calls.load(Ordering::Acquire), 1);
    assert!(fixture.actor.sessions[&key.scope()].last_lease_renewal > anchor);

    // With no time left the session ends, as it did before.
    eligible_identity_round(&mut fixture);
    leave_lease_time(&mut fixture, Duration::ZERO);
    fixture
        .actor
        .finish_maintenance(key.clone(), not_sent, Ok(Some(identity)))
        .await;
    assert!(!fixture.actor.sessions.contains_key(&key.scope()));
}

#[tokio::test]
async fn an_idle_session_outlasts_unanswered_checks_with_admission_stopped() {
    for (label, renewed) in [
        ("held-no-renewal", None),
        ("held-renewed", Some(Ok(true))),
        (
            "held-not-sent",
            Some(Err(timed_out(MaintenanceAuthorityOperation::RenewOwner))),
        ),
    ] {
        let mut fixture = owned_session_fixture(label).await;
        let key = fixture.key.clone();
        eligible_identity_round(&mut fixture);
        leave_lease_time(&mut fixture, Duration::from_secs(10));
        let anchor = fixture.actor.sessions[&key.scope()].last_lease_renewal;
        fixture.catalog.set_owner_read(OwnerReadMode::TimeOut);
        fixture
            .actor
            .finish_maintenance(
                key.clone(),
                renewed.map(|renewed| (Instant::now(), renewed)),
                Err(timed_out(MaintenanceAuthorityOperation::ResolveDevice)),
            )
            .await;
        let session = fixture.actor.sessions.get(&key.scope()).expect(label);
        assert_eq!(
            session.last_lease_renewal > anchor,
            matches!(renewed, Some(Ok(true))),
            "{label}: only a confirmed renewal moves the lease"
        );
        while fixture.catalog.current_owner_calls.load(Ordering::Acquire) < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            matches!(
                dispatch_outcome(&mut fixture).await,
                Some(EchoOutcome::Failure {
                    code: super::AUTHORITY_UNAVAILABLE,
                    execution: "not_dispatched",
                    ..
                })
            ),
            "{label}: nothing is admitted without an answer"
        );
        assert!(fixture.actor.rx.try_recv().is_err());

        fixture.catalog.set_owner_read(OwnerReadMode::Authoritative);
        let command = identity_recheck_command(&mut fixture.actor, &key).await;
        fixture.actor.handle(command).await;
        assert!(matches!(
            fixture.actor.sessions[&key.scope()].lease_maintenance,
            super::LeaseMaintenance::Idle
        ));
        assert_eq!(fixture.actor.maintenance_in_flight, 0);
        assert_eq!(fixture.catalog.release_calls.load(Ordering::Acquire), 0);
    }
}

#[tokio::test]
async fn an_idle_session_without_an_answer_ends_before_its_lease() {
    let mut fixture = owned_session_fixture("held-to-the-end").await;
    let key = fixture.key.clone();
    eligible_identity_round(&mut fixture);
    // The checks come after 0, then at most 250 and 750 ms. The next pause is
    // 750 ms or more, too long for this lease, so half a second stays spare.
    let left = Duration::from_millis(1_300);
    leave_lease_time(&mut fixture, left);
    let safe_end = Instant::now() + left;
    fixture.catalog.set_owner_read(OwnerReadMode::TimeOut);
    fixture
        .actor
        .finish_maintenance(
            key.clone(),
            None,
            Err(timed_out(MaintenanceAuthorityOperation::ResolveDevice)),
        )
        .await;
    let command = identity_recheck_command(&mut fixture.actor, &key).await;
    assert!(Instant::now() < safe_end, "the last check ends in time");
    fixture.actor.handle(command).await;
    assert!(!fixture.actor.sessions.contains_key(&key.scope()));
    assert_eq!(
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some(AUTHORITY_UNAVAILABLE)
    );
    assert_eq!(fixture.actor.maintenance_in_flight, 0);
}

/// What Redis may say of a renewal and of the device after it, in a session
/// without a stream: silence holds the session, and anything else that is not
/// a yes ends it (T3C-67).
#[tokio::test]
async fn silence_holds_an_idle_session_and_every_other_failure_ends_it() {
    use MaintenanceAuthorityCategory as Category;
    let silent = [Category::Timeout, Category::RedisIo, Category::RedisLoading];
    let refusing = [
        Category::RedisBackend,
        Category::WrongType,
        Category::Serialization,
        Category::Conflict,
        Category::Authorization,
        Category::NotFound,
        Category::InvalidInput,
        Category::RevisionOverflow,
    ];
    let renewals = [None, Some(Ok(true)), Some(Ok(false))].into_iter().chain(
        silent
            .iter()
            .chain(&refusing)
            .chain(&[Category::OutcomeUnknown])
            .map(|category| Some(Err(*category))),
    );
    for renewed in renewals {
        for category in silent.into_iter().chain(refusing) {
            let label = format!("{renewed:?} {category:?}");
            let mut fixture = owned_session_fixture("silence").await;
            let key = fixture.key.clone();
            eligible_identity_round(&mut fixture);
            let session = fixture.actor.sessions.get_mut(&key.scope()).unwrap();
            let before = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
            session.last_lease_renewal = before;
            fixture.catalog.lookups_hang.store(true, Ordering::Release);
            let asked = Instant::now();
            let renewal = renewed.map(|renewed| {
                let failure = |category| {
                    authority_failure(MaintenanceAuthorityOperation::RenewOwner, category)
                };
                (asked, renewed.map_err(failure))
            });
            let identity = Err(authority_failure(
                MaintenanceAuthorityOperation::ResolveDevice,
                category,
            ));
            fixture
                .actor
                .finish_maintenance(key.clone(), renewal, identity)
                .await;
            assert_eq!(fixture.actor.maintenance_in_flight, 0, "{label}");
            assert_eq!(fixture.catalog.renew_calls.load(Ordering::Acquire), 0);
            let renewal_allows = match renewed {
                None | Some(Ok(true) | Err(Category::OutcomeUnknown)) => true,
                Some(Err(category)) => silent.contains(&category),
                Some(Ok(false)) => false,
            };
            if !(renewal_allows && silent.contains(&category)) {
                assert!(fixture.actor.sessions.is_empty(), "{label}");
                continue;
            }
            let session = &fixture.actor.sessions[&key.scope()];
            let deadline = session.lease_maintenance.identity_recheck_deadline();
            let lease = if matches!(renewed, Some(Ok(true))) {
                asked
            } else {
                before
            };
            assert_eq!(session.last_lease_renewal, lease, "{label}");
            let bound = lease + OWNER_LEASE - super::OWNER_LEASE_SAFETY_MARGIN;
            assert!(deadline.is_some_and(|end| end < bound), "{label}");
            assert!(session.lease_maintenance.blocks_admission(), "{label}");
        }
    }
}

/// A renewal went out and its answer was lost with the connection, and so was
/// the read of the device. When Redis is back, the owner alone is not enough:
/// a credential that was revoked in between leaves it in place.
#[tokio::test]
async fn after_a_lost_renewal_both_the_device_and_the_owner_must_be_confirmed() {
    for revoked in [false, true] {
        let mut fixture = owned_session_fixture("lost-both").await;
        let key = fixture.key.clone();
        eligible_identity_round(&mut fixture);
        let session = fixture.actor.sessions.get_mut(&key.scope()).unwrap();
        let before = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
        session.last_lease_renewal = before;
        if revoked {
            let credential = session.identity.credential_id;
            fixture
                .catalog
                .revoke_credential(key.tenant_id, key.device_id, credential, Utc::now())
                .await
                .expect("revoke the credential");
        }
        let lost = authority_failure(
            MaintenanceAuthorityOperation::RenewOwner,
            MaintenanceAuthorityCategory::OutcomeUnknown,
        );
        let silent = authority_failure(
            MaintenanceAuthorityOperation::ResolveDevice,
            MaintenanceAuthorityCategory::RedisIo,
        );
        fixture
            .actor
            .finish_maintenance(key.clone(), Some((Instant::now(), Err(lost))), Err(silent))
            .await;
        assert_eq!(fixture.actor.sessions.len(), 1);
        let checked = tokio::time::timeout(Duration::from_secs(2), fixture.actor.rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(checked, Command::HeldDevicesRead { .. }));
        fixture.actor.handle(checked).await;
        if revoked {
            assert!(fixture.actor.sessions.is_empty());
            assert_eq!(last_reason(&fixture), Some("AUTHORIZATION_REVOKED"));
        } else {
            let session = &fixture.actor.sessions[&key.scope()];
            assert!(!session.lease_maintenance.blocks_admission());
            // The check never lengthens the lease that the relay counts on.
            assert!(session.last_lease_renewal <= before);
        }
        assert_eq!(fixture.catalog.renew_calls.load(Ordering::Acquire), 0);
    }
}

/// The renewal of a session never got a turn, or no answer. Its lease is over,
/// and so is it.
#[tokio::test]
async fn a_lease_that_ran_out_in_the_queue_ends_the_session() {
    for (age, in_flight, kept) in [
        (OWNER_LEASE - Duration::from_secs(1), false, true),
        (OWNER_LEASE - Duration::from_secs(1), true, true),
        (OWNER_LEASE, false, false),
        (OWNER_LEASE, true, false),
    ] {
        let mut fixture = owned_session_fixture("lease-queued").await;
        let key = fixture.key.clone();
        // No renewal gets a turn.
        fixture.actor.maintenance_in_flight = super::MAX_MAINTENANCE_AUTHORITY_IN_FLIGHT;
        let session = fixture.actor.sessions.get_mut(&key.scope()).unwrap();
        session.last_lease_renewal = Instant::now().checked_sub(age).unwrap();
        if in_flight {
            let started = super::LeaseEvent::RoundStarted;
            session.lease_maintenance.on_event(started).unwrap();
        }
        fixture.actor.tick().await;
        assert_eq!(fixture.actor.sessions.len(), usize::from(kept), "{age:?}");
        if !kept {
            assert_eq!(last_reason(&fixture), Some(AUTHORITY_UNAVAILABLE));
        }
    }
}

/// A settled device needs no read, so a gap shorter than its lease costs it
/// nothing: the renewal that could not be sent is tried again in each round.
#[tokio::test]
async fn a_settled_session_with_work_outlives_a_renewal_that_could_not_be_sent() {
    for category in [
        MaintenanceAuthorityCategory::RedisIo,
        MaintenanceAuthorityCategory::RedisLoading,
    ] {
        let mut fixture = settled_fixture("settled-gap").await;
        assert!(dispatch_outcome(&mut fixture).await.is_none());
        let key = fixture.key.clone();
        let session = fixture.actor.sessions.get_mut(&key.scope()).unwrap();
        let before = Instant::now().checked_sub(OWNER_LEASE / 2).unwrap();
        session.last_lease_renewal = before;
        let started = session
            .lease_maintenance
            .on_event(super::LeaseEvent::RoundStarted);
        started.unwrap();
        fixture.actor.maintenance_in_flight = 1;
        let failure = authority_failure(MaintenanceAuthorityOperation::RenewOwner, category);
        fixture
            .actor
            .finish_maintenance_round(key.clone(), Some((Instant::now(), Err(failure))), None)
            .await;
        let session = &fixture.actor.sessions[&key.scope()];
        assert_eq!(session.last_lease_renewal, before);
        assert!(!session.lease_maintenance.is_in_flight());
        let renewed = fixture.catalog.renew_calls.load(Ordering::Acquire);
        handle_round(&mut fixture, |_| false).await;
        assert_eq!(
            fixture.catalog.renew_calls.load(Ordering::Acquire),
            renewed + 1
        );
        assert!(fixture.actor.sessions[&key.scope()].last_lease_renewal > before);
    }
}

#[tokio::test]
async fn an_admitted_echo_is_not_retried_after_an_identity_timeout() {
    let mut fixture = owned_session_fixture("identity-recheck-active-work").await;
    assert!(
        dispatch_outcome(&mut fixture).await.is_none(),
        "the echo is admitted and remains outstanding"
    );
    let key = fixture.key.clone();
    eligible_identity_round(&mut fixture);
    fixture
        .actor
        .finish_maintenance(
            key.clone(),
            None,
            Err(authority_failure(
                MaintenanceAuthorityOperation::ResolveDevice,
                MaintenanceAuthorityCategory::Timeout,
            )),
        )
        .await;
    assert!(
        !fixture.actor.sessions.contains_key(&key.scope()),
        "active application work makes the identity timeout fail closed"
    );
    assert_eq!(fixture.catalog.renew_calls.load(Ordering::Acquire), 0);
    assert_eq!(
        fixture.catalog.release_calls.load(Ordering::Acquire),
        1,
        "only the terminal compare-release runs"
    );
    assert!(fixture.actor.rx.try_recv().is_err());
}

#[tokio::test]
async fn an_identity_recheck_result_cannot_touch_a_replacement_session() {
    let mut fixture = owned_session_fixture("identity-recheck-stale").await;
    let key = fixture.key.clone();
    let (_anchor, identity) = eligible_identity_round(&mut fixture);
    fixture
        .actor
        .finish_maintenance(
            key.clone(),
            None,
            Err(authority_failure(
                MaintenanceAuthorityOperation::ResolveDevice,
                MaintenanceAuthorityCategory::Timeout,
            )),
        )
        .await;
    let command = identity_recheck_command(&mut fixture.actor, &key).await;

    let replacement_key = SessionKey {
        session_id: "identity-recheck-successor".to_owned(),
        ..key.clone()
    };
    let (mut donor, _registration) =
        admitted_control_actor(identity.clone(), replacement_key.clone());
    let replacement = donor
        .sessions
        .remove(&replacement_key.scope())
        .expect("replacement session");
    assert!(
        fixture
            .actor
            .sessions
            .insert(replacement_key.scope(), replacement)
            .is_some(),
        "replacement takes the old session's scope"
    );
    let (replacement_before_identity, replacement_before_owner, replacement_before_anchor) =
        fixture
            .actor
            .sessions
            .get(&replacement_key.scope())
            .map(|session| {
                (
                    session.identity.clone(),
                    session.owner.clone(),
                    session.last_lease_renewal,
                )
            })
            .expect("replacement session");
    fixture.actor.handle(command).await;

    let replacement_after = fixture
        .actor
        .sessions
        .get(&replacement_key.scope())
        .expect("stale result leaves replacement session");
    assert_eq!(replacement_after.key, replacement_key);
    assert_eq!(replacement_after.identity, replacement_before_identity);
    assert_eq!(replacement_after.owner, replacement_before_owner);
    assert_eq!(
        replacement_after.last_lease_renewal,
        replacement_before_anchor
    );
    assert!(matches!(
        replacement_after.lease_maintenance,
        super::LeaseMaintenance::Idle
    ));
    assert_eq!(fixture.actor.maintenance_in_flight, 0);
    assert_eq!(fixture.catalog.renew_calls.load(Ordering::Acquire), 0);
    assert_eq!(fixture.catalog.release_calls.load(Ordering::Acquire), 0);
    assert!(fixture.actor.session_terminal_events.is_empty());
}

// ---- M6-C302 / M6-C40 option (d): a release the authority could not take
// is tried again by the cleanup worker, fenced and bounded.

/// A seeded catalog with one claimed owner whose lease far outlasts the
/// test, so a record that is gone was released and not expired.
async fn claimed_owner(session_id: &str) -> (Arc<LostReplyCatalog>, OwnerClaimRequest, OwnerClaim) {
    let (fixture, device_id, tenant_id, _tenant_b, _spki, _spki_b) = shared_device_fixture();
    let catalog = Arc::new(LostReplyCatalog::new());
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed release-retry fixture");
    let request = OwnerClaimRequest {
        deployment_incarnation: "test-incarnation".to_owned(),
        tenant_id,
        device_id,
        node_id: "test-node".to_owned(),
        boot_id: "test-boot".to_owned(),
        session_id: session_id.to_owned(),
        lease_expires_at: Utc::now() + ChronoDuration::hours(1),
    };
    let claim = catalog.claim_owner(&request).await.expect("claim owner");
    (catalog, request, claim)
}

async fn current_session(
    catalog: &LostReplyCatalog,
    request: &OwnerClaimRequest,
) -> Option<String> {
    catalog
        .inner
        .current_owner(request.tenant_id, request.device_id, Utc::now())
        .await
        .expect("read the owner")
        .map(|claim| claim.token.session_id)
}

#[tokio::test(start_paused = true)]
async fn a_release_the_authority_could_not_take_is_retried_until_it_answers() {
    let (catalog, request, claim) = claimed_owner("retry-until-answer").await;
    catalog.release_away.store(true, Ordering::Release);
    let worker = super::CleanupWorker::spawn(Arc::clone(&catalog) as SharedCatalog);
    let started = tokio::time::Instant::now();
    worker.enqueue(claim.token.clone());

    // Away for five seconds: tried again about once a second, never more.
    tokio::time::sleep(Duration::from_millis(5_500)).await;
    let while_away = catalog.release_calls.load(Ordering::Acquire);
    assert!(
        (5..=7).contains(&while_away),
        "one attempt and about one retry a second, got {while_away}"
    );
    assert_eq!(
        current_session(&catalog, &request).await.as_deref(),
        Some("retry-until-answer"),
        "the record is still there while the authority is away"
    );

    // Back: released at the next retry, long before the lease would lapse.
    catalog.release_away.store(false, Ordering::Release);
    tokio::time::sleep(super::OWNER_RELEASE_RETRY_INTERVAL + Duration::from_millis(100)).await;
    assert_eq!(current_session(&catalog, &request).await, None);
    assert!(started.elapsed() < super::OWNER_RELEASE_RETRY_WINDOW / 2);

    // Nothing is left to retry.
    let settled = catalog.release_calls.load(Ordering::Acquire);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(catalog.release_calls.load(Ordering::Acquire), settled);
    assert!(
        worker
            .shutdown_until(tokio::time::Instant::now() + super::CLEANUP_SHUTDOWN_TIMEOUT)
            .await,
        "a release that eventually settled must permit clean shutdown"
    );
}

/// A crowd of devices that lost their sessions waits for its claims to go.
#[tokio::test(start_paused = true)]
async fn many_claims_are_released_together() {
    const LEFT: usize = 60;
    let (catalog, _request, claim) = claimed_owner("crowd").await;
    catalog.release_takes.store(200, Ordering::Release);
    catalog.release_away.store(true, Ordering::Release);
    let worker = super::CleanupWorker::spawn(Arc::clone(&catalog) as SharedCatalog);
    let calls = || catalog.release_calls.load(Ordering::Acquire);
    for _ in 0..LEFT {
        worker.enqueue(claim.token.clone());
    }
    // One after the other they would take 12 s, away or not.
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(calls(), LEFT);

    // All are kept.  Away, each pass costs one attempt.
    tokio::time::sleep(Duration::from_millis(3_000)).await;
    assert!((LEFT + 2..LEFT + 5).contains(&calls()), "{}", calls());
    let before = calls();
    catalog.release_away.store(false, Ordering::Release);
    tokio::time::sleep(Duration::from_secs(2)).await;
    // One may have been under way.
    assert!(calls() >= before + LEFT - 1, "{}", calls());
    assert!(
        worker
            .shutdown_until(tokio::time::Instant::now() + super::CLEANUP_SHUTDOWN_TIMEOUT)
            .await
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_release_is_given_up_once_its_lease_would_have_lapsed() {
    let (catalog, request, claim) = claimed_owner("retry-window").await;
    catalog.release_away.store(true, Ordering::Release);
    let worker = super::CleanupWorker::spawn(Arc::clone(&catalog) as SharedCatalog);
    worker.enqueue(claim.token.clone());

    tokio::time::sleep(super::OWNER_RELEASE_RETRY_WINDOW + Duration::from_secs(2)).await;
    let given_up_at = catalog.release_calls.load(Ordering::Acquire);
    assert!(given_up_at >= 2, "it was retried inside the window");

    // The authority answers only after the window: the item is no longer
    // offered, so this record (whose test lease is an hour) stays.
    catalog.release_away.store(false, Ordering::Release);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(catalog.release_calls.load(Ordering::Acquire), given_up_at);
    assert_eq!(
        current_session(&catalog, &request).await.as_deref(),
        Some("retry-window")
    );
    assert!(
        !worker
            .shutdown_until(tokio::time::Instant::now() + super::CLEANUP_SHUTDOWN_TIMEOUT)
            .await,
        "a release abandoned after its retry window must not report clean shutdown"
    );
}

#[tokio::test(start_paused = true)]
async fn a_retried_release_never_touches_a_successor() {
    let (catalog, request, claim) = claimed_owner("retry-predecessor").await;
    catalog.release_away.store(true, Ordering::Release);
    let worker = super::CleanupWorker::spawn(Arc::clone(&catalog) as SharedCatalog);
    worker.enqueue(claim.token.clone());
    tokio::time::sleep(Duration::from_millis(1_500)).await;

    // While the retry is pending the record changes hands: the predecessor's
    // goes and a successor session claims the device.
    assert!(
        catalog
            .inner
            .release_owner(&claim.token)
            .await
            .expect("release the predecessor")
    );
    let successor = OwnerClaimRequest {
        session_id: "retry-successor".to_owned(),
        ..request.clone()
    };
    catalog
        .inner
        .claim_owner(&successor)
        .await
        .expect("successor claim");

    let before = catalog.release_calls.load(Ordering::Acquire);
    catalog.release_away.store(false, Ordering::Release);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        catalog.release_calls.load(Ordering::Acquire) > before,
        "the retry ran against the answering authority"
    );
    assert_eq!(
        current_session(&catalog, &request).await.as_deref(),
        Some("retry-successor"),
        "the retried release is fenced on the predecessor's exact token"
    );
    assert!(
        worker
            .shutdown_until(tokio::time::Instant::now() + super::CLEANUP_SHUTDOWN_TIMEOUT)
            .await,
        "a fenced no-op release is a settled worker outcome"
    );
}

#[tokio::test(start_paused = true)]
async fn a_claim_guard_whose_lookup_failed_is_retried_too() {
    let (catalog, request, _claim) = claimed_owner("retry-claim-guard").await;
    catalog.set_owner_read(OwnerReadMode::Fail);
    let worker = super::CleanupWorker::spawn(Arc::clone(&catalog) as SharedCatalog);
    let mut guard = super::OwnerClaimCleanup::new(worker.dispatcher());
    guard.arm_request(request.clone());
    drop(guard);
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    assert_eq!(
        current_session(&catalog, &request).await.as_deref(),
        Some("retry-claim-guard")
    );

    catalog.set_owner_read(OwnerReadMode::Authoritative);
    tokio::time::sleep(super::OWNER_RELEASE_RETRY_INTERVAL + Duration::from_millis(100)).await;
    assert_eq!(current_session(&catalog, &request).await, None);
    assert!(
        worker
            .shutdown_until(tokio::time::Instant::now() + super::CLEANUP_SHUTDOWN_TIMEOUT)
            .await,
        "a claim cleanup that eventually settled must permit clean shutdown"
    );
}

#[tokio::test(start_paused = true)]
async fn a_release_waiting_on_the_authority_does_not_hold_relay_shutdown() {
    let (catalog, request, claim) = claimed_owner("retry-shutdown").await;
    catalog.release_away.store(true, Ordering::Release);
    let worker = super::CleanupWorker::spawn(Arc::clone(&catalog) as SharedCatalog);
    worker.enqueue(claim.token.clone());
    tokio::time::sleep(Duration::from_millis(2_500)).await;

    let started = tokio::time::Instant::now();
    let joined = worker
        .shutdown_until(started + super::CLEANUP_SHUTDOWN_TIMEOUT)
        .await;
    assert!(!joined, "an unsettled release must fail the worker outcome");
    assert!(started.elapsed() < Duration::from_secs(1));
    // Left to lease expiry, as every failed release was before.
    assert_eq!(
        current_session(&catalog, &request).await.as_deref(),
        Some("retry-shutdown")
    );
}

#[tokio::test]
async fn joining_devices_take_turns_and_one_that_leaves_gives_its_turn_up() {
    let turns = Arc::new(super::AdmissionTurns::of(1));
    let shutdown = tokio_util::sync::CancellationToken::new();
    let (mut first, _first_waits) = oneshot::channel::<()>();
    let held = super::admission_turn(Arc::clone(&turns), &mut first, &shutdown)
        .await
        .expect("a free turn");

    let (order_tx, mut order) = mpsc::channel(4);
    let mut waiting = Vec::new();
    let mut receivers = Vec::new();
    for index in 0..4 {
        let (mut response, receiver) = oneshot::channel::<()>();
        receivers.push(Some(receiver));
        let (turns, order) = (Arc::clone(&turns), order_tx.clone());
        let shutdown = shutdown.clone();
        waiting.push(tokio::spawn(async move {
            let turn = super::admission_turn(turns, &mut response, &shutdown).await;
            if turn.is_ok() {
                order.try_send(index).expect("room for each");
            }
            turn.is_ok()
        }));
        tokio::task::yield_now().await;
    }
    receivers[1] = None;
    assert!(
        !(&mut waiting[1]).await.expect("the one that left"),
        "it doesn't wait for a turn it has no use for"
    );
    assert!(order.try_recv().is_err());
    drop(held);
    for index in [0, 2, 3] {
        assert!((&mut waiting[index]).await.expect("a turn"));
        assert_eq!(order.try_recv(), Ok(index), "first come, first served");
    }

    // A relay that stops gives none of those still in line a turn, free or not.
    shutdown.cancel();
    let (mut late, _late_waits) = oneshot::channel::<()>();
    assert!(matches!(
        super::admission_turn(turns, &mut late, &shutdown).await,
        Err(super::RelayError::Shutdown)
    ));
}

fn relay_over(catalog: &Arc<LostReplyCatalog>) -> crate::RelayHandle {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("OIDC key");
    let approved =
        tunnel_catalog::ApprovedJwk::from_ed25519_der("lost-claim", key.public_key_raw())
            .expect("OIDC verification key");
    let oidc = tunnel_catalog::OidcConfig::new(
        "https://lost-claim.example",
        ["lost-claim".to_owned()],
        vec![approved],
    )
    .expect("OIDC config");
    let oidc = tunnel_catalog::OidcVerifier::new(oidc).expect("OIDC verifier");
    crate::RelayHandle::spawn(
        crate::config::RelayOptions::new(Arc::new(oidc)),
        Arc::clone(catalog) as SharedCatalog,
    )
}

fn hello(name: &str, device_id: Uuid) -> tunnel_protocol::Hello {
    let mut hello = tunnel_protocol::Hello::new(name, device_id.to_string(), 1, 0);
    hello.features = vec![
        super::wire::M1_PROFILE_FEATURE.to_owned(),
        super::wire::ORDERED_ROTATION_FEATURE.to_owned(),
        "echo".to_owned(),
    ];
    hello
}

/// A relay that stops while the catalog looks a device up claims no owner for
/// it afterwards, though the device still waits.
#[tokio::test]
async fn a_relay_that_stops_during_a_lookup_claims_no_owner_after_it() {
    let (mut fixture, device_id, _tenant, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("key");
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("params");
    let role = format!("urn:agent-tunnel:device:{device_id}");
    let role = rcgen::SanType::URI(role.try_into().expect("URI"));
    params.subject_alt_names.push(role);
    let certificate = params.self_signed(&key).expect("certificate");
    let identity = tunnel_transport::leaf_identity_from_der(certificate.der()).expect("identity");
    for credential in &mut fixture.credentials {
        if credential.spki_fingerprint == spki {
            credential.spki_fingerprint = identity.spki_sha256().to_hex();
        }
    }
    let catalog = Arc::new(LostReplyCatalog::new());
    catalog.seed_fixture(&fixture).await.expect("seed");
    let handle = relay_over(&catalog);
    catalog.lookups_hang.store(true, Ordering::Release);
    let joining = tokio::spawn({
        let handle = handle.clone();
        async move {
            handle
                .register_control(
                    identity,
                    tunnel_protocol::ControlMessage::Hello(hello("stopping", device_id)),
                )
                .await
        }
    });
    let looked_up = async {
        while catalog.lookups_waiting.load(Ordering::Acquire) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), looked_up)
        .await
        .expect("the lookup is asked for");
    let stopping = tokio::spawn({
        let handle = handle.clone();
        async move { handle.shutdown().await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    catalog.lookups_go.notify_one();
    let stopped = stopping.await.expect("the stop is joined");
    assert!(stopped.is_ok(), "{stopped:?}");
    assert!(joining.await.expect("the join is joined").is_err());
    assert_eq!(catalog.claim_calls.load(Ordering::Acquire), 0);
}

/// M6-C892: Redis ran a claim, and its answer was lost with the rest of its
/// batch.  What that costs is one admission: the relay does not take the
/// device for admitted, does not claim again, finds the claim by its exact
/// identity, releases it, and admits the device when it comes back.  The
/// costs of a renewal whose answer was lost are in
/// `lost_renewal_reply_keeps_the_session_unready_without_replay_until_the_owner_is_read_back`
/// and `failed_owner_read_keeps_the_session_unready_until_the_confirmed_lease_runs_out`.
#[tokio::test]
async fn a_claim_whose_answer_was_lost_costs_one_admission_and_one_release() {
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = Arc::new(LostReplyCatalog::new());
    catalog.seed_fixture(&fixture).await.expect("seed");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve")
        .expect("device");
    let handle = relay_over(&catalog);
    let join = |name: &str| {
        handle.register_forwarded_control(identity.clone(), spki.clone(), hello(name, device_id))
    };
    catalog.lose_claim_replies.store(1, Ordering::Release);
    let lost = join("lost").await;
    assert!(
        matches!(lost, Err(crate::RelayError::Catalog(_))),
        "an unknown claim admits nobody"
    );
    assert_eq!(catalog.claim_calls.load(Ordering::Acquire), 1, "no replay");

    // The release runs by itself, with nothing else to wake it.
    let released = async {
        while catalog
            .inner
            .current_owner(tenant_id, device_id, Utc::now())
            .await
            .expect("owner read")
            .is_some()
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), released)
        .await
        .expect("the claim is released long before its lease ends");
    assert_eq!(catalog.current_owner_calls.load(Ordering::Acquire), 1);
    assert_eq!(catalog.release_calls.load(Ordering::Acquire), 1);

    let back = join("back").await.expect("nothing in its way");
    let owner = catalog
        .inner
        .current_owner(tenant_id, device_id, Utc::now())
        .await
        .expect("owner read")
        .expect("one owner");
    assert_eq!(owner.token.session_id, back.key.session_id);
    assert_eq!(catalog.claim_calls.load(Ordering::Acquire), 2);
    let _ = handle.shutdown().await;
}

/// While Redis is silent one read asks for all held devices, however many. Its
/// first answer lets the others follow in groups, and each device has its own.
#[tokio::test]
async fn held_devices_are_asked_for_by_one_read_and_confirmed_in_groups() {
    const HELD: usize = 200;
    let mut fixture = owned_session_fixture("held-many").await;
    let known = fixture.key.clone();
    fixture.catalog.lookups_hang.store(true, Ordering::Release);
    let mut keys = vec![known.clone()];
    let mut sockets = Vec::new();
    for index in 1..HELD {
        // The catalog knows none of these.
        let key = super::fleet_maintenance_tests::key(index);
        let mut identity = super::fleet_maintenance_tests::identity(&key, index);
        identity.spki_fingerprint = format!("{index:064x}");
        let (mut donor, registration) = admitted_control_actor(identity, key.clone());
        let mut session = donor.sessions.remove(&key.scope()).unwrap();
        let (data_tx, data_rx) = mpsc::channel(1);
        session.attach_data_for_test(data_tx);
        sockets.push((data_rx, registration, donor));
        fixture.actor.sessions.insert(key.scope(), session);
        keys.push(key);
    }
    for key in &keys {
        fixture.key = key.clone();
        eligible_identity_round(&mut fixture);
        let silent = timed_out(MaintenanceAuthorityOperation::ResolveDevice);
        let actor = &mut fixture.actor;
        actor
            .finish_maintenance(key.clone(), None, Err(silent))
            .await;
    }
    let held = |actor: &RelayActor| {
        let sessions = actor.sessions.values();
        let held = sessions.filter_map(|it| it.lease_maintenance.identity_recheck_deadline());
        held.count()
    };
    let waited = held(&fixture.actor);
    assert!(waited > 150, "{waited}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(fixture.catalog.lookups_waiting.load(Ordering::Acquire), 1);

    fixture.catalog.lookups_hang.store(false, Ordering::Release);
    let mut reads = 0;
    while held(&fixture.actor) > 0 {
        let command = tokio::time::timeout(Duration::from_secs(5), fixture.actor.rx.recv());
        let command = command.await.expect("an answer").unwrap();
        reads += usize::from(matches!(command, Command::HeldDevicesRead { .. }));
        fixture.actor.handle(command).await;
    }
    assert!(
        reads <= 2 + waited / tunnel_catalog::MAX_DEVICE_STANDINGS,
        "{reads}"
    );
    assert_eq!(fixture.actor.sessions.len(), 1 + HELD - keys.len());
    let left = &fixture.actor.sessions[&known.scope()];
    assert!(!left.lease_maintenance.blocks_admission());
    assert_eq!(last_reason(&fixture), Some("AUTHORIZATION_REVOKED"));
}

// ---- M6-C900: one read for the whole relay in place of one for each device.

/// Handle what a round answers, except the results that `hold` takes.
async fn handle_round(
    fixture: &mut Fixture,
    mut hold: impl FnMut(&Command) -> bool,
) -> Vec<Command> {
    let mut held = Vec::new();
    fixture.actor.tick().await;
    while let Ok(Some(command)) =
        tokio::time::timeout(Duration::from_millis(50), fixture.actor.rx.recv()).await
    {
        if hold(&command) {
            held.push(command);
        } else {
            fixture.actor.handle(command).await;
        }
    }
    held
}

/// A session whose device was read and that needs no read now.
async fn settled_fixture(session_id: &str) -> Fixture {
    let mut fixture = owned_session_fixture(session_id).await;
    fixture.catalog.change_number.store(5, Ordering::Release);
    for _ in 0..2 {
        handle_round(&mut fixture, |_| false).await;
    }
    let read = fixture.catalog.lookup_calls.load(Ordering::Acquire);
    handle_round(&mut fixture, |_| false).await;
    assert_eq!(fixture.catalog.lookup_calls.load(Ordering::Acquire), read);
    fixture
}

fn last_reason(fixture: &Fixture) -> Option<&'static str> {
    let last = fixture.actor.session_terminal_events.back();
    last.map(|event| event.reason)
}

async fn revoke(fixture: &Fixture) {
    let (tenant_id, device_id) = (fixture.key.tenant_id, fixture.key.device_id);
    let revoked = fixture
        .catalog
        .revoke_device(tenant_id, device_id, Utc::now());
    revoked.await.expect("revoke the device");
}

#[tokio::test]
async fn a_settled_device_is_renewed_without_a_read_of_its_own() {
    let mut fixture = settled_fixture("settled-renewal").await;
    let read = fixture.catalog.lookup_calls.load(Ordering::Acquire);
    let renewed = fixture.catalog.renew_calls.load(Ordering::Acquire);
    let session = fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .unwrap();
    session.last_lease_renewal = Instant::now().checked_sub(OWNER_LEASE / 2).unwrap();
    handle_round(&mut fixture, |_| false).await;
    let calls = |count: &AtomicUsize| count.load(Ordering::Acquire);
    assert_eq!(calls(&fixture.catalog.renew_calls), renewed + 1);
    assert_eq!(calls(&fixture.catalog.lookup_calls), read);
    let session = &fixture.actor.sessions[&fixture.key.scope()];
    assert!(session.last_lease_renewal.elapsed() < Duration::from_secs(5));
}

/// A renewal of a device that needs no read: answered late, or never sent.
#[tokio::test]
async fn a_renewal_without_a_read_moves_the_lease_only_by_its_own_answer() {
    let lease = OWNER_LEASE - super::OWNER_LEASE_SAFETY_MARGIN;
    let not_sent = || {
        Err(authority_failure(
            MaintenanceAuthorityOperation::RenewOwner,
            MaintenanceAuthorityCategory::Timeout,
        ))
    };
    for (age, renewed, kept) in [
        (OWNER_LEASE / 2, Ok(true), true),
        (OWNER_LEASE / 2, not_sent(), true),
        (lease, not_sent(), false),
    ] {
        let mut fixture = settled_fixture("settled-late").await;
        let key = fixture.key.clone();
        let read = fixture.catalog.lookup_calls.load(Ordering::Acquire);
        let asked = Instant::now().checked_sub(Duration::from_secs(2)).unwrap();
        let before = Instant::now().checked_sub(age).unwrap();
        let session = fixture.actor.sessions.get_mut(&key.scope()).unwrap();
        session.last_lease_renewal = before;
        session
            .lease_maintenance
            .on_event(super::LeaseEvent::RoundStarted)
            .unwrap();
        fixture.actor.maintenance_in_flight = 1;
        let expected = if renewed.is_ok() { asked } else { before };
        fixture
            .actor
            .finish_maintenance_round(key.clone(), Some((asked, renewed)), None)
            .await;
        assert_eq!(fixture.actor.maintenance_in_flight, 0);
        assert_eq!(fixture.catalog.lookup_calls.load(Ordering::Acquire), read);
        if kept {
            let session = &fixture.actor.sessions[&key.scope()];
            assert_eq!(session.last_lease_renewal, expected);
            assert!(!session.lease_maintenance.is_in_flight());
        } else {
            assert!(fixture.actor.sessions.is_empty());
            assert_eq!(last_reason(&fixture), Some(AUTHORITY_UNAVAILABLE));
        }
    }
}

/// The renewal went out without a read, and was written. Its answer comes
/// after the news of the revocation, and does not hide it.
#[tokio::test]
async fn a_change_that_overtakes_a_renewal_without_a_read_ends_the_session() {
    let mut fixture = settled_fixture("settled-renewing").await;
    let key = fixture.key.clone();
    let read = fixture.catalog.lookup_calls.load(Ordering::Acquire);
    let session = fixture.actor.sessions.get_mut(&key.scope()).unwrap();
    session.last_lease_renewal = Instant::now().checked_sub(OWNER_LEASE / 2).unwrap();
    let is_result = |command: &Command| matches!(command, Command::MaintenanceResult { .. });
    let renewal = handle_round(&mut fixture, is_result).await;
    assert!(matches!(
        renewal[..],
        [Command::MaintenanceResult {
            renewed: Some((_, Ok(true))),
            identity: None,
            ..
        }]
    ));
    revoke(&fixture).await;
    fixture.catalog.change_named.store(true, Ordering::Release);
    fixture.catalog.change_number.store(6, Ordering::Release);
    assert!(handle_round(&mut fixture, is_result).await.is_empty());
    for command in renewal {
        fixture.actor.handle(command).await;
    }
    assert_eq!(fixture.catalog.lookup_calls.load(Ordering::Acquire), read);
    handle_round(&mut fixture, |_| false).await;
    assert!(fixture.actor.sessions.is_empty());
    assert_eq!(last_reason(&fixture), Some("AUTHORIZATION_REVOKED"));
}

#[tokio::test]
async fn a_revoked_device_ends_in_the_round_that_hears_of_a_change() {
    // Whether the change names the device or not, as one by an older relay.
    for named in [true, false] {
        let mut fixture = settled_fixture("settled-revoked").await;
        revoke(&fixture).await;
        fixture.catalog.change_named.store(named, Ordering::Release);
        fixture.catalog.change_number.store(6, Ordering::Release);
        handle_round(&mut fixture, |_| false).await;
        assert!(fixture.actor.sessions.is_empty(), "named: {named}");
        assert_eq!(last_reason(&fixture), Some("AUTHORIZATION_REVOKED"));
    }
}

#[tokio::test]
async fn a_refused_renewal_of_a_revoked_device_reads_the_reason() {
    let mut fixture = settled_fixture("settled-refused").await;
    revoke(&fixture).await;
    // The number says nothing: the change is not one of the catalog's.
    let session = fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .unwrap();
    session.last_lease_renewal = Instant::now().checked_sub(OWNER_LEASE / 2).unwrap();
    handle_round(&mut fixture, |_| false).await;
    assert!(fixture.actor.sessions.is_empty());
    assert_eq!(last_reason(&fixture), Some("AUTHORIZATION_REVOKED"));
}

#[tokio::test]
async fn a_read_from_before_the_revocation_does_not_settle_the_device() {
    let mut fixture = owned_session_fixture("settled-overtaken").await;
    fixture.catalog.change_number.store(5, Ordering::Release);
    handle_round(&mut fixture, |_| false).await;
    // Read, and answered with the device as it was.
    let is_result = |command: &Command| matches!(command, Command::MaintenanceResult { .. });
    let stale = handle_round(&mut fixture, is_result).await;
    assert_eq!(stale.len(), 1);
    revoke(&fixture).await;
    fixture.catalog.change_named.store(true, Ordering::Release);
    fixture.catalog.change_number.store(6, Ordering::Release);
    handle_round(&mut fixture, is_result).await;
    for command in stale {
        fixture.actor.handle(command).await;
    }
    assert!(!fixture.actor.sessions.is_empty());
    handle_round(&mut fixture, |_| false).await;
    assert!(fixture.actor.sessions.is_empty());
    assert_eq!(last_reason(&fixture), Some("AUTHORIZATION_REVOKED"));
}

#[tokio::test]
async fn without_an_answer_every_device_is_read_again() {
    let mut fixture = settled_fixture("settled-silent").await;
    fixture.catalog.changes_hang.store(true, Ordering::Release);
    let read = fixture.catalog.lookup_calls.load(Ordering::Acquire);
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    revoke(&fixture).await;
    handle_round(&mut fixture, |_| false).await;
    assert!(fixture.catalog.lookup_calls.load(Ordering::Acquire) > read);
    assert!(fixture.actor.sessions.is_empty());
    assert_eq!(last_reason(&fixture), Some("AUTHORIZATION_REVOKED"));
}

#[tokio::test]
async fn a_second_change_while_all_devices_are_read_is_not_lost() {
    let mut fixture = settled_fixture("settled-twice").await;
    // Any device may have changed: this one is read, and is as it was.
    fixture.catalog.change_number.store(6, Ordering::Release);
    let is_result = |command: &Command| matches!(command, Command::MaintenanceResult { .. });
    let stale = handle_round(&mut fixture, is_result).await;
    assert_eq!(stale.len(), 1);
    // And now it does change, before that answer is looked at.
    revoke(&fixture).await;
    fixture.catalog.change_number.store(7, Ordering::Release);
    handle_round(&mut fixture, is_result).await;
    for command in stale {
        fixture.actor.handle(command).await;
    }
    for _ in 0..2 {
        handle_round(&mut fixture, |_| false).await;
    }
    assert!(fixture.actor.sessions.is_empty());
    assert_eq!(last_reason(&fixture), Some("AUTHORIZATION_REVOKED"));
}

/// The lease that a renewal left started when it was asked for, however long
/// the check after it took (M6-C894).
#[tokio::test]
async fn a_renewed_lease_counts_from_the_renewal() {
    for answered in [true, false] {
        let mut fixture = owned_session_fixture("renewed").await;
        let key = fixture.key.clone();
        let (_, identity) = eligible_identity_round(&mut fixture);
        let asked = Instant::now() - Duration::from_secs(2);
        let session = fixture.actor.sessions.get_mut(&key.scope()).unwrap();
        session.last_lease_renewal = asked - Duration::from_secs(5);
        let check = if answered {
            Ok(Some(identity))
        } else {
            Err(authority_failure(
                MaintenanceAuthorityOperation::ResolveDevice,
                MaintenanceAuthorityCategory::Timeout,
            ))
        };
        fixture
            .actor
            .finish_maintenance(key.clone(), Some((asked, Ok(true))), check)
            .await;
        let session = &fixture.actor.sessions[&key.scope()];
        assert_eq!(session.last_lease_renewal, asked);
    }
}
