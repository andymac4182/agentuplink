//! A catalog whose grant reads can be held, so a test can keep calls in the
//! middle of their checks while they hold their permits.

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::watch;
use tunnel_catalog::{
    AttachmentTicket, AttachmentTicketConsumeRequest, AttachmentTicketIssueRequest,
    AuthenticatedConsumer, Catalog, CatalogError, CatalogFixture, ConsumedAttachmentTicket,
    DeviceIdentity, DeviceListFilter, DeviceService, DeviceSummary, GrantSnapshot, GrantSpec,
    MemoryCatalog, NodeFenceState, OwnerClaim, OwnerClaimRequest, OwnerRead, OwnerToken,
    RelayBeacon, ServiceCandidates, ServiceQuery, ServiceRead, SignedMembershipRecord,
};
use uuid::Uuid;

type Result<T> = std::result::Result<T, CatalogError>;

/// Which tenants' grant reads wait, and how many wait now.
pub(super) struct GatedCatalog {
    inner: Arc<MemoryCatalog>,
    /// Each held tenant with the number of reads that may still pass.
    held: watch::Sender<BTreeMap<Uuid, usize>>,
    reads: watch::Sender<usize>,
    /// Reads of an owner by itself.
    owner_reads: AtomicUsize,
    /// Reads of a grant by itself.
    grant_reads: AtomicUsize,
    /// Read the exits of a group together, as Redis does.
    reads_groups: AtomicBool,
    /// Reads of a caller with a whole group, and with one exit.
    group_reads: AtomicUsize,
    exit_reads: AtomicUsize,
    /// An exit that such a read cannot read.
    unreadable: watch::Sender<Option<Uuid>>,
    /// How long a read of a consumer and one of a grant take.
    delay: watch::Sender<Duration>,
    /// Every read of a consumer fails.
    fails_consumers: bool,
    claims: AtomicUsize,
}

/// Hold this instead of a tenant to hold the reads of device identities.
pub(super) const DEVICES: Uuid = Uuid::nil();

/// Hold this instead of a tenant to hold the answers to owner claims. Others
/// can read the claim meanwhile.
pub(super) const CLAIMS: Uuid = Uuid::max();

/// Hold the initial consumer lookup, before the owner or grant is read.
pub(super) const CONSUMERS: Uuid = Uuid::from_u128(u128::MAX - 1);

/// Hold this instead of a tenant to hold the answers to owner reads.
pub(super) const OWNERS: Uuid = Uuid::from_u128(1);

impl GatedCatalog {
    pub(super) fn new(inner: Arc<MemoryCatalog>) -> Self {
        Self {
            inner,
            held: watch::Sender::new(BTreeMap::new()),
            reads: watch::Sender::new(0),
            owner_reads: AtomicUsize::new(0),
            grant_reads: AtomicUsize::new(0),
            reads_groups: AtomicBool::new(false),
            group_reads: AtomicUsize::new(0),
            exit_reads: AtomicUsize::new(0),
            unreadable: watch::Sender::new(None),
            delay: watch::Sender::new(Duration::ZERO),
            fails_consumers: false,
            claims: AtomicUsize::new(0),
        }
    }

    /// A catalog that cannot read any consumer.
    #[cfg(feature = "http3")]
    pub(super) fn failing_consumers(inner: Arc<MemoryCatalog>) -> Self {
        Self {
            fails_consumers: true,
            ..Self::new(inner)
        }
    }

    #[cfg(feature = "http3")]
    pub(super) fn owner_reads(&self) -> usize {
        self.owner_reads.load(Ordering::Acquire)
    }

    #[cfg(feature = "http3")]
    pub(super) fn grant_reads(&self) -> usize {
        self.grant_reads.load(Ordering::Acquire)
    }

    /// How often a caller was read with a whole group, and with one exit.
    #[cfg(feature = "http3")]
    pub(super) fn common_reads(&self) -> (usize, usize) {
        let read = |count: &AtomicUsize| count.load(Ordering::Acquire);
        (read(&self.group_reads), read(&self.exit_reads))
    }

    /// From now on, one read answers for a caller and a whole group.
    #[cfg(feature = "http3")]
    pub(super) fn read_groups_together(&self) {
        self.reads_groups.store(true, Ordering::Release);
    }

    /// From now on, a common read cannot read this exit.
    #[cfg(feature = "http3")]
    pub(super) fn cannot_read(&self, exit: Uuid) {
        self.unreadable.send_replace(Some(exit));
    }

    /// From now on, reads of a consumer and of a grant take this long.
    #[cfg(feature = "http3")]
    pub(super) fn delay(&self, time: Duration) {
        self.delay.send_replace(time);
    }

    async fn take_time(&self) {
        let time = *self.delay.borrow();
        if !time.is_zero() {
            tokio::time::sleep(time).await;
        }
    }

    /// Hold this tenant's grant reads until [`Self::release`].
    pub(super) fn hold(&self, tenant: Uuid) {
        self.hold_after(tenant, 0);
    }

    /// Let this many of the tenant's grant reads pass, then hold the rest.
    pub(super) fn hold_after(&self, tenant: Uuid, reads: usize) {
        self.held.send_modify(|held| {
            held.insert(tenant, reads);
        });
    }

    pub(super) fn release(&self, tenant: Uuid) {
        self.held.send_modify(|held| {
            held.remove(&tenant);
        });
    }

    /// How many owner claims were made.
    pub(super) fn claims(&self) -> usize {
        self.claims.load(Ordering::Acquire)
    }

    async fn wait_while_held(&self, key: Uuid) {
        let mut held = self.held.subscribe();
        let mut hold = false;
        self.held.send_modify(|held| {
            if let Some(passes) = held.get_mut(&key) {
                hold = *passes == 0;
                *passes = passes.saturating_sub(1);
            }
        });
        if hold {
            let _read = HeldRead::new(&self.reads);
            let _ = held.wait_for(|held| !held.contains_key(&key)).await;
        }
    }

    /// Return once this many reads are held.
    pub(super) async fn until_held(&self, reads: usize) {
        let mut now = self.reads.subscribe();
        let reached = now.wait_for(|now| *now == reads);
        let reached = tokio::time::timeout(Duration::from_secs(20), reached).await;
        let held = *self.reads.borrow();
        assert!(reached.is_ok(), "{held} grant reads are held, not {reads}");
    }
}

/// Counts one held read, also when its call is dropped.
struct HeldRead<'a>(&'a watch::Sender<usize>);

impl<'a> HeldRead<'a> {
    fn new(reads: &'a watch::Sender<usize>) -> Self {
        reads.send_modify(|reads| *reads += 1);
        Self(reads)
    }
}

impl Drop for HeldRead<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|reads| *reads -= 1);
    }
}

#[async_trait]
impl Catalog for GatedCatalog {
    async fn authorize(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        read_started_at: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Result<Option<GrantSnapshot>> {
        self.grant_reads.fetch_add(1, Ordering::AcqRel);
        self.wait_while_held(principal.tenant_id).await;
        self.take_time().await;
        self.inner
            .authorize(principal, device_id, service_id, read_started_at, at)
            .await
    }

    async fn resolve_device(
        &self,
        spki: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceIdentity>> {
        self.wait_while_held(DEVICES).await;
        self.inner.resolve_device(spki, at).await
    }

    async fn resolve_consumer(
        &self,
        issuer: &str,
        subject: &str,
        tenant: Option<Uuid>,
    ) -> Result<Option<AuthenticatedConsumer>> {
        self.wait_while_held(CONSUMERS).await;
        if self.fails_consumers {
            return Err(CatalogError::Database(
                std::io::Error::other("consumer reads fail").into(),
            ));
        }
        self.take_time().await;
        self.inner.resolve_consumer(issuer, subject, tenant).await
    }

    async fn resolve_consumer_for_service(
        &self,
        issuer: &str,
        subject: &str,
        tenant: Option<Uuid>,
        query: ServiceQuery<'_>,
        started: DateTime<Utc>,
    ) -> Result<Option<(AuthenticatedConsumer, Option<ServiceRead>)>> {
        let Some(consumer) = self.resolve_consumer(issuer, subject, tenant).await? else {
            return Ok(None);
        };
        if !self.reads_groups.load(Ordering::Acquire) {
            return Ok(Some((consumer, None)));
        }
        let query = match query {
            ServiceQuery::Group(query) => query,
            ServiceQuery::Device {
                device_id,
                service_id,
                operation,
                ..
            } => {
                self.exit_reads.fetch_add(1, Ordering::AcqRel);
                let filter = DeviceListFilter::default();
                let listed = self
                    .inner
                    .list_devices_filtered(&consumer, &filter, started)
                    .await?;
                let read = self
                    .inner
                    .authorized_owner(&consumer, device_id, service_id, operation, started)
                    .await?;
                let read = DeviceService {
                    device_id,
                    service_id,
                    device: listed.into_iter().find(|it| it.device_id == device_id),
                    owner: read.as_ref().map(|(_, owner)| OwnerRead(owner.clone())),
                    grant: read.map(|(grant, _)| grant),
                };
                return Ok(Some((consumer, Some(ServiceRead::Device(Box::new(read))))));
            }
        };
        self.group_reads.fetch_add(1, Ordering::AcqRel);
        let (service, group) = (query.service_id, query.group_id.expect("a group"));
        let inner = &self.inner;
        let unreadable = *self.unreadable.borrow();
        let visible = if unreadable.is_some() {
            // As from an index that is not ready: every exit of the service.
            let filter = DeviceListFilter {
                service_id: Some(service),
                ..DeviceListFilter::default()
            };
            inner
                .list_devices_filtered(&consumer, &filter, started)
                .await?
        } else {
            inner
                .exit_group_candidates(&consumer, service, group, started)
                .await?
        };
        let mut authorized = BTreeMap::new();
        for device in &visible {
            let id = device.device_id;
            if Some(id) == unreadable {
                continue;
            }
            let read = inner
                .authorized_owner(&consumer, id, service, query.operation, started)
                .await?;
            authorized.extend(read.map(|read| (id, read)));
        }
        let read = ServiceCandidates {
            visible,
            authorized: Some(authorized),
            unreadable: unreadable.into_iter().collect(),
        };
        Ok(Some((consumer, Some(ServiceRead::Group(read)))))
    }

    async fn list_devices_filtered(
        &self,
        principal: &AuthenticatedConsumer,
        filter: &DeviceListFilter,
        at: DateTime<Utc>,
    ) -> Result<Vec<DeviceSummary>> {
        self.inner
            .list_devices_filtered(principal, filter, at)
            .await
    }

    async fn upsert_grant(&self, spec: &GrantSpec) -> Result<GrantSnapshot> {
        self.inner.upsert_grant(spec).await
    }

    async fn revoke_grant(
        &self,
        tenant: Uuid,
        principal: Uuid,
        device: Uuid,
        service: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64> {
        self.inner
            .revoke_grant(tenant, principal, device, service, at)
            .await
    }

    async fn revoke_device(&self, tenant: Uuid, device: Uuid, at: DateTime<Utc>) -> Result<u64> {
        self.inner.revoke_device(tenant, device, at).await
    }

    async fn revoke_credential(
        &self,
        tenant: Uuid,
        device: Uuid,
        credential: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64> {
        self.inner
            .revoke_credential(tenant, device, credential, at)
            .await
    }

    async fn seed_fixture(&self, fixture: &CatalogFixture) -> Result<()> {
        self.inner.seed_fixture(fixture).await
    }

    async fn claim_owner(&self, request: &OwnerClaimRequest) -> Result<OwnerClaim> {
        self.claims.fetch_add(1, Ordering::AcqRel);
        let claim = self.inner.claim_owner(request).await;
        self.wait_while_held(CLAIMS).await;
        claim
    }

    async fn renew_owner(&self, token: &OwnerToken, expires_at: DateTime<Utc>) -> Result<bool> {
        self.inner.renew_owner(token, expires_at).await
    }

    async fn release_owner(&self, token: &OwnerToken) -> Result<bool> {
        self.inner.release_owner(token).await
    }

    async fn current_owner(
        &self,
        tenant: Uuid,
        device: Uuid,
        at: DateTime<Utc>,
    ) -> Result<Option<OwnerClaim>> {
        self.owner_reads.fetch_add(1, Ordering::AcqRel);
        let owner = self.inner.current_owner(tenant, device, at).await;
        self.wait_while_held(OWNERS).await;
        owner
    }

    async fn issue_attachment_ticket(
        &self,
        request: &AttachmentTicketIssueRequest,
    ) -> Result<AttachmentTicket> {
        self.inner.issue_attachment_ticket(request).await
    }

    async fn consume_attachment_ticket(
        &self,
        request: &AttachmentTicketConsumeRequest,
    ) -> Result<ConsumedAttachmentTicket> {
        self.inner.consume_attachment_ticket(request).await
    }

    async fn read_signed_membership(&self) -> Result<Option<SignedMembershipRecord>> {
        self.inner.read_signed_membership().await
    }

    async fn establish_node_fence(&self, boot: &RelayBeacon, ttl: Duration) -> Result<()> {
        self.inner.establish_node_fence(boot, ttl).await
    }

    async fn refresh_node_fence(
        &self,
        boot: &RelayBeacon,
        ttl: Duration,
    ) -> Result<NodeFenceState> {
        self.inner.refresh_node_fence(boot, ttl).await
    }

    async fn read_node_fence(&self, boot: &RelayBeacon) -> Result<NodeFenceState> {
        self.inner.read_node_fence(boot).await
    }

    async fn clear_node_fence(&self, boot: &RelayBeacon) -> Result<bool> {
        self.inner.clear_node_fence(boot).await
    }
}
