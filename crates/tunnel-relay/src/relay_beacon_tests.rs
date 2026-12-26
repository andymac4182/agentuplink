//! Task row E1-14: the relay liveness beacon and bounded peer-beacon reads.

use std::{
    sync::atomic::{AtomicU8, Ordering as AtomicOrdering},
    time::Instant,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tunnel_catalog::{
    AttachmentTicket, AttachmentTicketConsumeRequest, AttachmentTicketIssueRequest,
    AuthenticatedConsumer, Catalog, CatalogError, CatalogFixture, ConsumedAttachmentTicket,
    DeviceIdentity, DeviceListFilter, DeviceSummary, GrantSnapshot, GrantSpec, MemoryCatalog,
    OwnerClaim, OwnerClaimRequest, OwnerToken, SignedMembershipRecord,
};
use uuid::Uuid;

use super::*;

/// The synthetic deployment incarnation every beacon test uses.
pub(crate) const TEST_INCARNATION: &str = "e1-14-incarnation";

/// How the beacon operations of [`SwitchableBeacons`] behave.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum BeaconFault {
    /// Operations reach the memory catalog.
    None = 0,
    /// Operations fail as a lost authority connection does.
    Fail = 1,
    /// Operations never answer.
    Hang = 2,
    /// Operations are refused by the authority (a definite answer).
    Refuse = 3,
}

/// A memory catalog whose beacon reads and writes can be made to fail (a
/// lost connection) or to hang (a stalled authority), independently.
pub(crate) struct SwitchableBeacons {
    inner: MemoryCatalog,
    reads: AtomicU8,
    writes: AtomicU8,
    /// Departure publications begun, counted before any fault applies.
    departure_attempts: tokio::sync::watch::Sender<u64>,
    /// The hold of [`Self::hold_next_departure`]: armed, reached, released.
    departure_hold: std::sync::atomic::AtomicBool,
    departure_held: tokio::sync::watch::Sender<bool>,
    departure_released: tokio::sync::watch::Sender<bool>,
    /// Presence reads under way, the most at once, and all of them.
    presence_reads: tokio::sync::watch::Sender<(usize, usize, usize)>,
    /// Whether presence reads wait before they reach the catalog.
    reads_gated: tokio::sync::watch::Sender<bool>,
}

impl SwitchableBeacons {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryCatalog::default(),
            reads: AtomicU8::new(BeaconFault::None as u8),
            writes: AtomicU8::new(BeaconFault::None as u8),
            departure_attempts: tokio::sync::watch::Sender::new(0),
            departure_hold: std::sync::atomic::AtomicBool::new(false),
            departure_held: tokio::sync::watch::Sender::new(false),
            departure_released: tokio::sync::watch::Sender::new(false),
            presence_reads: tokio::sync::watch::Sender::new((0, 0, 0)),
            reads_gated: tokio::sync::watch::Sender::new(false),
        })
    }

    /// Make presence reads wait until the gate is opened again.
    pub(crate) fn gate_reads(&self, gated: bool) {
        self.reads_gated.send_replace(gated);
    }

    pub(crate) fn reads_now_peak_and_all(&self) -> (usize, usize, usize) {
        *self.presence_reads.borrow()
    }

    /// Resolves once a departure publication has begun (whatever becomes
    /// of it).
    pub(crate) async fn departure_attempted(&self) {
        let mut attempts = self.departure_attempts.subscribe();
        let _ = attempts.wait_for(|attempts| *attempts > 0).await;
    }

    /// Hold the next departure publication after the marker is stored and
    /// before the publication returns to the stopping relay, until
    /// [`Self::release_departure`].  The publisher bounds the whole call by
    /// its operation deadline, so a hold must be released well inside it.
    pub(crate) fn hold_next_departure(&self) {
        self.departure_hold.store(true, AtomicOrdering::Release);
    }

    /// Resolves once a held publication has stored its marker.
    pub(crate) async fn departure_held(&self) {
        let mut held = self.departure_held.subscribe();
        let _ = held.wait_for(|held| *held).await;
    }

    pub(crate) fn release_departure(&self) {
        self.departure_released.send_replace(true);
    }

    /// The boot named by `node_id`'s stored departure marker, if any.
    pub(crate) async fn departed(&self, node_id: &str) -> Option<String> {
        self.inner
            .read_relay_presence(TEST_INCARNATION, node_id)
            .await
            .expect("stored presence")
            .departed
    }

    pub(crate) fn set_reads(&self, fault: BeaconFault) {
        self.reads.store(fault as u8, AtomicOrdering::Release);
    }

    pub(crate) fn set_writes(&self, fault: BeaconFault) {
        self.writes.store(fault as u8, AtomicOrdering::Release);
    }

    /// Write `node_id`'s beacon directly, as that relay's own process would.
    pub(crate) async fn publish(&self, node_id: &str, boot_id: &str, ttl: Duration) {
        self.inner
            .refresh_relay_beacon(&beacon(node_id, boot_id), ttl)
            .await
            .expect("publish beacon");
    }

    /// Remove `node_id`'s beacon directly, as its lapse or shutdown would.
    pub(crate) async fn withdraw(&self, node_id: &str, boot_id: &str) {
        self.inner
            .clear_relay_beacon(&beacon(node_id, boot_id))
            .await
            .expect("withdraw beacon");
    }

    /// Write `node_id`'s departure marker directly, as that relay's own
    /// graceful stop would (its beacon for the same boot is deleted too).
    pub(crate) async fn depart(&self, node_id: &str, boot_id: &str, ttl: Duration) {
        self.inner
            .publish_relay_departure(&beacon(node_id, boot_id), ttl)
            .await
            .expect("publish departure");
    }

    pub(crate) async fn stored(&self, node_id: &str) -> Option<String> {
        self.inner
            .read_relay_beacon(TEST_INCARNATION, node_id)
            .await
            .expect("stored beacon")
    }

    async fn fault(cell: &AtomicU8) -> Result<(), CatalogError> {
        match cell.load(AtomicOrdering::Acquire) {
            0 => Ok(()),
            1 => Err(CatalogError::Database(
                std::io::Error::from(std::io::ErrorKind::ConnectionReset).into(),
            )),
            2 => std::future::pending().await,
            _ => Err(CatalogError::Unauthorized),
        }
    }
}

/// Counts a presence read as open until it ends or its reader gives up.
struct OpenRead<'a>(&'a tokio::sync::watch::Sender<(usize, usize, usize)>);

impl<'a> OpenRead<'a> {
    fn begin(reads: &'a tokio::sync::watch::Sender<(usize, usize, usize)>) -> Self {
        reads.send_modify(|(now, peak, all)| {
            *now += 1;
            *all += 1;
            *peak = (*peak).max(*now);
        });
        Self(reads)
    }
}

impl Drop for OpenRead<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|(now, _, _)| *now -= 1);
    }
}

fn beacon(node_id: &str, boot_id: &str) -> RelayBeacon {
    RelayBeacon {
        deployment_incarnation: TEST_INCARNATION.to_owned(),
        node_id: node_id.to_owned(),
        boot_id: boot_id.to_owned(),
    }
}

#[async_trait]
impl Catalog for SwitchableBeacons {
    async fn refresh_relay_beacon(
        &self,
        beacon: &RelayBeacon,
        ttl: Duration,
    ) -> Result<(), CatalogError> {
        Self::fault(&self.writes).await?;
        self.inner.refresh_relay_beacon(beacon, ttl).await
    }

    async fn read_relay_beacon(
        &self,
        deployment_incarnation: &str,
        node_id: &str,
    ) -> Result<Option<String>, CatalogError> {
        Self::fault(&self.reads).await?;
        self.inner
            .read_relay_beacon(deployment_incarnation, node_id)
            .await
    }

    async fn establish_node_fence(
        &self,
        boot: &RelayBeacon,
        ttl: Duration,
    ) -> Result<(), CatalogError> {
        Self::fault(&self.writes).await?;
        self.inner.establish_node_fence(boot, ttl).await
    }

    async fn refresh_node_fence(
        &self,
        boot: &RelayBeacon,
        ttl: Duration,
    ) -> Result<tunnel_catalog::NodeFenceState, CatalogError> {
        Self::fault(&self.writes).await?;
        self.inner.refresh_node_fence(boot, ttl).await
    }

    async fn read_node_fence(
        &self,
        boot: &RelayBeacon,
    ) -> Result<tunnel_catalog::NodeFenceState, CatalogError> {
        Self::fault(&self.reads).await?;
        self.inner.read_node_fence(boot).await
    }

    async fn clear_node_fence(&self, boot: &RelayBeacon) -> Result<bool, CatalogError> {
        Self::fault(&self.writes).await?;
        self.inner.clear_node_fence(boot).await
    }

    async fn clear_relay_beacon(&self, beacon: &RelayBeacon) -> Result<bool, CatalogError> {
        Self::fault(&self.writes).await?;
        self.inner.clear_relay_beacon(beacon).await
    }

    async fn publish_relay_departure(
        &self,
        beacon: &RelayBeacon,
        ttl: Duration,
    ) -> Result<(), CatalogError> {
        self.departure_attempts
            .send_modify(|attempts| *attempts += 1);
        Self::fault(&self.writes).await?;
        self.inner.publish_relay_departure(beacon, ttl).await?;
        if self.departure_hold.swap(false, AtomicOrdering::AcqRel) {
            let mut released = self.departure_released.subscribe();
            self.departure_held.send_replace(true);
            let _ = released.wait_for(|released| *released).await;
        }
        Ok(())
    }

    async fn clear_relay_departure(
        &self,
        deployment_incarnation: &str,
        node_id: &str,
    ) -> Result<bool, CatalogError> {
        Self::fault(&self.writes).await?;
        self.inner
            .clear_relay_departure(deployment_incarnation, node_id)
            .await
    }

    async fn read_relay_presence(
        &self,
        deployment_incarnation: &str,
        node_id: &str,
    ) -> Result<tunnel_catalog::RelayPresence, CatalogError> {
        let _open = OpenRead::begin(&self.presence_reads);
        let _ = self.reads_gated.subscribe().wait_for(|gated| !gated).await;
        Self::fault(&self.reads).await?;
        self.inner
            .read_relay_presence(deployment_incarnation, node_id)
            .await
    }

    async fn resolve_device(
        &self,
        spki_fingerprint: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceIdentity>, CatalogError> {
        self.inner.resolve_device(spki_fingerprint, at).await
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
        self.inner.claim_owner(request).await
    }

    async fn renew_owner(
        &self,
        token: &OwnerToken,
        lease_expires_at: DateTime<Utc>,
    ) -> Result<bool, CatalogError> {
        self.inner.renew_owner(token, lease_expires_at).await
    }

    async fn release_owner(&self, token: &OwnerToken) -> Result<bool, CatalogError> {
        self.inner.release_owner(token).await
    }

    async fn current_owner(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<Option<OwnerClaim>, CatalogError> {
        self.inner.current_owner(tenant_id, device_id, at).await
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

/// A liveness handle for `node_id` over `catalog`, with the default timing.
pub(crate) fn liveness_for(catalog: &Arc<SwitchableBeacons>, node_id: &str) -> Arc<RelayLiveness> {
    let shared: SharedCatalog = Arc::clone(catalog) as SharedCatalog;
    RelayLiveness::new(
        shared,
        TEST_INCARNATION,
        node_id,
        format!("{node_id}-boot"),
        RelayBeaconTiming::default(),
    )
    .expect("liveness")
}

#[test]
fn timing_requires_a_lifetime_of_at_least_two_refresh_periods() {
    let default = RelayBeaconTiming::default();
    assert_eq!(default.ttl(), Duration::from_secs(15));
    assert_eq!(default.refresh(), Duration::from_secs(5));
    assert_eq!(
        RelayBeaconTiming::new(default.ttl(), default.refresh()),
        Ok(default),
        "the defaults are themselves a valid timing"
    );
    assert!(RelayBeaconTiming::new(Duration::from_secs(10), Duration::from_secs(5)).is_ok());
    assert_eq!(
        RelayBeaconTiming::new(Duration::from_millis(9_999), Duration::from_secs(5)),
        Err(RelayBeaconError::TtlShorterThanRefreshPeriods)
    );
    assert_eq!(
        RelayBeaconTiming::new(Duration::from_millis(999), Duration::from_millis(100)),
        Err(RelayBeaconError::InvalidTtl)
    );
    assert_eq!(
        RelayBeaconTiming::new(Duration::from_secs(301), Duration::from_secs(5)),
        Err(RelayBeaconError::InvalidTtl)
    );
    assert_eq!(
        RelayBeaconTiming::new(Duration::from_secs(15), Duration::from_millis(99)),
        Err(RelayBeaconError::InvalidRefresh)
    );
}

#[test]
fn an_empty_identity_is_refused() {
    let catalog = SwitchableBeacons::new();
    for (incarnation, node, boot) in [("", "n", "b"), ("i", " ", "b"), ("i", "n", "")] {
        let shared: SharedCatalog = Arc::clone(&catalog) as SharedCatalog;
        assert_eq!(
            RelayLiveness::new(
                shared,
                incarnation,
                node,
                boot,
                RelayBeaconTiming::default()
            )
            .err(),
            Some(RelayBeaconError::InvalidIdentity)
        );
    }
}

/// The refresh task writes at once and keeps the beacon alive; a failed
/// write is counted and retried, and the next success is recorded.
#[tokio::test]
async fn the_refresh_task_writes_counts_failures_and_recovers() {
    let catalog = SwitchableBeacons::new();
    let shared: SharedCatalog = Arc::clone(&catalog) as SharedCatalog;
    let timing =
        RelayBeaconTiming::new(Duration::from_secs(1), Duration::from_millis(100)).expect("timing");
    let liveness = RelayLiveness::new(shared, TEST_INCARNATION, "relay-a", "boot-1", timing)
        .expect("liveness");
    assert_eq!(
        catalog.stored("relay-a").await,
        None,
        "nothing before spawn"
    );
    assert_eq!(liveness.diagnostics(), RelayLivenessDiagnostics::default());

    let cancel = CancellationToken::new();
    let task = liveness.spawn_refresh(cancel.clone());
    until(|| liveness.diagnostics().beacon_writes >= 2).await;
    assert_eq!(catalog.stored("relay-a").await.as_deref(), Some("boot-1"));
    assert!(liveness.diagnostics().last_write_ok);
    assert_eq!(liveness.diagnostics().beacon_write_failures, 0);

    catalog.set_writes(BeaconFault::Fail);
    until(|| liveness.diagnostics().beacon_write_failures >= 2).await;
    assert!(!liveness.diagnostics().last_write_ok);
    let writes_before = liveness.diagnostics().beacon_writes;

    catalog.set_writes(BeaconFault::None);
    until(|| liveness.diagnostics().beacon_writes > writes_before).await;
    assert!(
        liveness.diagnostics().last_write_ok,
        "the write did not recover"
    );

    // Stopping the task does not delete the beacon; `clear` does, and only
    // for this exact boot.
    cancel.cancel();
    task.await.expect("refresh task");
    assert_eq!(catalog.stored("relay-a").await.as_deref(), Some("boot-1"));
    catalog
        .publish("relay-a", "boot-2", Duration::from_secs(5))
        .await;
    assert!(!liveness.clear().await, "another boot's beacon was deleted");
    assert_eq!(catalog.stored("relay-a").await.as_deref(), Some("boot-2"));
    catalog
        .publish("relay-a", "boot-1", Duration::from_secs(5))
        .await;
    assert!(liveness.clear().await);
    assert_eq!(catalog.stored("relay-a").await, None);
}

/// A beacon that is no longer refreshed lapses on its own: this is what a
/// hard-stopped relay looks like to its peers.
#[tokio::test]
async fn an_unrefreshed_beacon_lapses() {
    let catalog = SwitchableBeacons::new();
    let observer = liveness_for(&catalog, "relay-a");
    catalog
        .publish("relay-b", "boot-b", Duration::from_secs(1))
        .await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Present
    );
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Absent
    );
    assert_eq!(observer.diagnostics().beacon_read_failures, 0);
}

/// Only an answered read that finds nothing is absence.  A failed read and
/// a read that never answers are both failures, are counted, and are bounded.
#[tokio::test]
async fn a_failed_or_hung_read_is_never_absence() {
    let catalog = SwitchableBeacons::new();
    let observer = liveness_for(&catalog, "relay-a");
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Absent,
        "control: an answered read with no beacon is absence"
    );
    catalog.set_reads(BeaconFault::Fail);
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::ReadFailed
    );
    assert_eq!(observer.diagnostics().beacon_read_failures, 1);

    catalog.set_reads(BeaconFault::Hang);
    let started = Instant::now();
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::ReadFailed
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= RELAY_BEACON_OPERATION_DEADLINE
            && elapsed < RELAY_BEACON_OPERATION_DEADLINE + Duration::from_secs(2),
        "a hung read took {elapsed:?}"
    );
    assert_eq!(observer.diagnostics().beacon_read_failures, 2);

    // A hung write is bounded and counted the same way.
    catalog.set_writes(BeaconFault::Hang);
    let started = Instant::now();
    assert!(!observer.refresh_once().await);
    assert!(started.elapsed() < RELAY_BEACON_OPERATION_DEADLINE + Duration::from_secs(2));
    assert_eq!(observer.diagnostics().beacon_write_failures, 1);
    assert!(!observer.clear().await, "a hung delete reported success");
}

async fn until(mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "condition not reached within ten seconds"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---- E1-33: a graceful stop is announced before the relay is gone ----

/// The excuse decision table over one successful read.  A live beacon wins
/// over everything; a marker counts only with the beacon absent.
#[test]
fn e1_33_departure_decision_table() {
    let presence = |beacon: Option<&str>, departed: Option<&str>| tunnel_catalog::RelayPresence {
        beacon: beacon.map(str::to_owned),
        departed: departed.map(str::to_owned),
    };
    for (beacon, departed, expected) in [
        (None, None, PeerBeaconObservation::Absent),
        (None, Some("boot-1"), PeerBeaconObservation::Departed),
        (Some("boot-1"), None, PeerBeaconObservation::Present),
        // A stale marker beside a live beacon, same boot or a successor.
        (
            Some("boot-1"),
            Some("boot-1"),
            PeerBeaconObservation::Present,
        ),
        (
            Some("boot-2"),
            Some("boot-1"),
            PeerBeaconObservation::Present,
        ),
    ] {
        assert_eq!(
            PeerBeaconObservation::from_presence(&presence(beacon, departed)),
            expected,
            "beacon={beacon:?} departed={departed:?}"
        );
    }
}

/// What a peer reads at each step of a relay's life: running, departed,
/// marker lapsed, restarted.  A failed read is never a departure.
#[tokio::test]
async fn e1_33_a_peer_reads_departure_only_from_a_marker_without_a_beacon() {
    let catalog = SwitchableBeacons::new();
    let observer = liveness_for(&catalog, "relay-a");
    let ttl = Duration::from_secs(1);
    catalog
        .publish("relay-b", "boot-b", Duration::from_secs(60))
        .await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Present
    );
    // A superseded boot's marker beside the running boot's beacon.
    catalog.depart("relay-b", "boot-old", ttl).await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Present,
        "a stale marker excused a running relay"
    );
    // The running boot departs: marker written, its beacon deleted.
    catalog.depart("relay-b", "boot-b", ttl).await;
    assert_eq!(catalog.stored("relay-b").await, None);
    catalog.set_reads(BeaconFault::Fail);
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::ReadFailed
    );
    catalog.set_reads(BeaconFault::None);
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Departed
    );
    let presence = observer.observe_peer_presence("relay-b").await;
    assert_eq!(presence.departed_boot.as_deref(), Some("boot-b"));
    assert_eq!(presence.beacon_boot, None);
    // The marker is never permanent: once it lapses the read is plain
    // absence, which needs the confirmations.
    tokio::time::sleep(ttl + Duration::from_millis(150)).await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Absent
    );
    // A restart clears the marker with its first beacon write.
    catalog
        .depart("relay-b", "boot-b", Duration::from_secs(60))
        .await;
    catalog
        .publish("relay-b", "boot-c", Duration::from_secs(60))
        .await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Present
    );
    catalog.withdraw("relay-b", "boot-c").await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Absent,
        "the restarted relay's first write left its predecessor's marker"
    );
}

/// The departing process: one step writes the marker and deletes its own
/// beacon, and from then on this process attempts no beacon write at all,
/// also after the marker has lapsed and the authority would accept one.  A
/// failed publication is counted and writes nothing.
#[tokio::test]
async fn e1_33_a_departed_process_never_writes_its_beacon_again() {
    let catalog = SwitchableBeacons::new();
    let shared: SharedCatalog = Arc::clone(&catalog) as SharedCatalog;
    // A one second lifetime, so the marker lapses inside the test.
    let liveness = RelayLiveness::new(
        shared,
        TEST_INCARNATION,
        "relay-a",
        "relay-a-boot",
        RelayBeaconTiming::new(Duration::from_secs(1), Duration::from_millis(200)).expect("timing"),
    )
    .expect("liveness");
    let observer = liveness_for(&catalog, "relay-b");
    assert!(liveness.refresh_once().await);
    assert_eq!(
        observer.observe_peer("relay-a").await,
        PeerBeaconObservation::Present
    );
    catalog.set_writes(BeaconFault::Fail);
    assert!(!liveness.publish_departure().await);
    assert!(liveness.departing());
    assert_eq!(liveness.diagnostics().departure_failures, 1);
    assert_eq!(
        observer.observe_peer("relay-a").await,
        PeerBeaconObservation::Present,
        "a failed publication changed what peers read"
    );
    // The process stops refreshing as soon as it begins to depart, even
    // though this publication failed: with writes still failing, a refresh
    // that reached the authority would be counted as a write failure.
    let before = liveness.diagnostics();
    assert!(!liveness.refresh_once().await);
    assert_eq!(
        liveness.diagnostics().beacon_write_failures,
        before.beacon_write_failures,
        "a departing process attempted a beacon write"
    );
    catalog.set_writes(BeaconFault::None);
    assert!(liveness.publish_departure().await);
    assert_eq!(liveness.diagnostics().departures_published, 1);
    assert_eq!(
        observer.observe_peer("relay-a").await,
        PeerBeaconObservation::Departed
    );
    assert!(
        !liveness.refresh_once().await,
        "a departed process refreshed"
    );
    // A write that was already in flight is refused by the authority.
    assert!(matches!(
        catalog
            .refresh_relay_beacon(&beacon("relay-a", "relay-a-boot"), Duration::from_secs(60))
            .await,
        Err(CatalogError::Conflict(tunnel_catalog::RELAY_DEPARTED))
    ));
    // The marker lapses with the process still alive.  The authority would
    // now accept a write; the process still attempts none.
    tokio::time::sleep(Duration::from_millis(1_150)).await;
    assert_eq!(
        observer.observe_peer("relay-a").await,
        PeerBeaconObservation::Absent,
        "control: the marker lapsed"
    );
    assert!(!liveness.refresh_once().await);
    assert_eq!(
        catalog.stored("relay-a").await,
        None,
        "a departed process resurrected its beacon after its marker lapsed"
    );
    let after = liveness.diagnostics();
    assert_eq!(
        (after.beacon_writes, after.beacon_write_failures),
        (before.beacon_writes, before.beacon_write_failures)
    );
}

/// E1-33: a starting relay deletes its node's departure marker before it
/// binds anything, in bounded attempts, and refuses to start when the
/// authority never acknowledges the delete.
#[tokio::test]
async fn e1_33_a_starting_relay_clears_its_nodes_marker_or_does_not_start() {
    let catalog = SwitchableBeacons::new();
    let shared: SharedCatalog = Arc::clone(&catalog) as SharedCatalog;
    let observer = liveness_for(&catalog, "relay-a");
    catalog
        .depart("relay-b", "previous-boot", Duration::from_secs(60))
        .await;
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Departed
    );
    // A lost connection may heal: every attempt is made, with the doubling
    // wait between them, and the diagnostic keeps the failure's kind.
    catalog.set_writes(BeaconFault::Fail);
    let started = Instant::now();
    let refused = crate::relay_beacon::clear_departure_marker_before_start(
        &shared,
        TEST_INCARNATION,
        "relay-b",
    )
    .await
    .expect_err("a failing authority cleared the marker");
    let waited = started.elapsed();
    assert_eq!(
        refused,
        RelayBeaconError::DepartureMarkerNotCleared {
            cause: crate::relay_beacon::DepartureClearFailure::Database,
            attempts: crate::relay_beacon::DEPARTURE_CLEAR_ATTEMPTS,
        }
    );
    assert!(
        waited >= crate::relay_beacon::DEPARTURE_CLEAR_BACKOFF * 3
            && waited < crate::relay_beacon::DEPARTURE_CLEAR_BACKOFF * 3 + Duration::from_secs(2),
        "three attempts at a failing authority took {waited:?}, not the two backoffs"
    );
    assert_eq!(
        refused.to_string(),
        "relay departure marker could not be cleared before startup (cause=database, attempts=3)"
    );
    // A refusal is a definite answer: one attempt, no wait.
    catalog.set_writes(BeaconFault::Refuse);
    let started = Instant::now();
    let refused = crate::relay_beacon::clear_departure_marker_before_start(
        &shared,
        TEST_INCARNATION,
        "relay-b",
    )
    .await
    .expect_err("a refusing authority cleared the marker");
    assert_eq!(
        refused,
        RelayBeaconError::DepartureMarkerNotCleared {
            cause: crate::relay_beacon::DepartureClearFailure::Refused("unauthorized"),
            attempts: 1,
        }
    );
    assert!(
        started.elapsed() < crate::relay_beacon::DEPARTURE_CLEAR_BACKOFF,
        "a refused delete was retried or waited: {:?}",
        started.elapsed()
    );
    assert_eq!(
        refused.to_string(),
        "relay departure marker could not be cleared before startup (cause=unauthorized, attempts=1)"
    );
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Departed,
        "control: a failed delete left the marker"
    );
    catalog.set_writes(BeaconFault::None);
    assert_eq!(
        crate::relay_beacon::clear_departure_marker_before_start(
            &shared,
            TEST_INCARNATION,
            "relay-b"
        )
        .await,
        Ok(true)
    );
    // No beacon yet (the listener is not bound): plain absence, which needs
    // the confirmations, and nothing left for a one-pass excuse.
    assert_eq!(
        observer.observe_peer("relay-b").await,
        PeerBeaconObservation::Absent
    );
    assert_eq!(
        crate::relay_beacon::clear_departure_marker_before_start(
            &shared,
            TEST_INCARNATION,
            "relay-b"
        )
        .await,
        Ok(false)
    );
}
