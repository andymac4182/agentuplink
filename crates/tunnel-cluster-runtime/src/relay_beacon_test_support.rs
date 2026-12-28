//! Task row E1-14: the relay liveness beacon and bounded peer-beacon reads.

use std::sync::atomic::{AtomicU8, Ordering as AtomicOrdering};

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
pub const TEST_INCARNATION: &str = "e1-14-incarnation";

/// How the beacon operations of [`SwitchableBeacons`] behave.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BeaconFault {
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
pub struct SwitchableBeacons {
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
    pub fn new() -> Arc<Self> {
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
    pub fn gate_reads(&self, gated: bool) {
        self.reads_gated.send_replace(gated);
    }

    pub fn reads_now_peak_and_all(&self) -> (usize, usize, usize) {
        *self.presence_reads.borrow()
    }

    /// Resolves once a departure publication has begun (whatever becomes
    /// of it).
    pub async fn departure_attempted(&self) {
        let mut attempts = self.departure_attempts.subscribe();
        let _ = attempts.wait_for(|attempts| *attempts > 0).await;
    }

    /// Hold the next departure publication after the marker is stored and
    /// before the publication returns to the stopping relay, until
    /// [`Self::release_departure`].  The publisher bounds the whole call by
    /// its operation deadline, so a hold must be released well inside it.
    pub fn hold_next_departure(&self) {
        self.departure_hold.store(true, AtomicOrdering::Release);
    }

    /// Resolves once a held publication has stored its marker.
    pub async fn departure_held(&self) {
        let mut held = self.departure_held.subscribe();
        let _ = held.wait_for(|held| *held).await;
    }

    pub fn release_departure(&self) {
        self.departure_released.send_replace(true);
    }

    /// The boot named by `node_id`'s stored departure marker, if any.
    pub async fn departed(&self, node_id: &str) -> Option<String> {
        self.inner
            .read_relay_presence(TEST_INCARNATION, node_id)
            .await
            .expect("stored presence")
            .departed
    }

    pub fn set_reads(&self, fault: BeaconFault) {
        self.reads.store(fault as u8, AtomicOrdering::Release);
    }

    pub fn set_writes(&self, fault: BeaconFault) {
        self.writes.store(fault as u8, AtomicOrdering::Release);
    }

    /// Write `node_id`'s beacon directly, as that relay's own process would.
    pub async fn publish(&self, node_id: &str, boot_id: &str, ttl: Duration) {
        self.inner
            .refresh_relay_beacon(&beacon(node_id, boot_id), ttl)
            .await
            .expect("publish beacon");
    }

    /// Remove `node_id`'s beacon directly, as its lapse or shutdown would.
    pub async fn withdraw(&self, node_id: &str, boot_id: &str) {
        self.inner
            .clear_relay_beacon(&beacon(node_id, boot_id))
            .await
            .expect("withdraw beacon");
    }

    /// Write `node_id`'s departure marker directly, as that relay's own
    /// graceful stop would (its beacon for the same boot is deleted too).
    pub async fn depart(&self, node_id: &str, boot_id: &str, ttl: Duration) {
        self.inner
            .publish_relay_departure(&beacon(node_id, boot_id), ttl)
            .await
            .expect("publish departure");
    }

    pub async fn stored(&self, node_id: &str) -> Option<String> {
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

pub fn beacon(node_id: &str, boot_id: &str) -> RelayBeacon {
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
pub fn liveness_for(catalog: &Arc<SwitchableBeacons>, node_id: &str) -> Arc<RelayLiveness> {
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
