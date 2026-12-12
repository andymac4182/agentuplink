use crate::types::valid_principal_identity;
use crate::{
    AttachmentTicket, AttachmentTicketConsumeRequest, AttachmentTicketIssueRequest,
    AuthenticatedConsumer, Catalog, CatalogError, CatalogFixture, ConsumedAttachmentTicket,
    CredentialRecord, DeviceIdentity, DeviceListFilter, DeviceSummary, FixtureDevice,
    GrantSnapshot, GrantSpec, MAX_SIGNED_MEMBERSHIP_RECORDS, MembershipRecord, OwnerClaim,
    OwnerClaimRequest, OwnerToken, PrincipalIdentity, ServiceRecord, ServiceSpec,
    SignedMembershipRecord, cluster,
};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

/// Bound of the owning actor's command queue. Operations never wait on
/// anything, so the queue only absorbs bursts; a caller that finds it full
/// waits for room (backpressure) and nothing is dropped.
const COMMAND_QUEUE_BOUND: usize = 64;

/// The owning actor is not running: the runtime that first used the catalog
/// has shut down, or an operation panicked.
const ACTOR_GONE: CatalogError = CatalogError::Conflict("memory catalog actor is not running");

/// One whole catalog operation. The actor runs each to completion before the
/// next, which is what makes it atomic across every key it touches -- the
/// guarantee the Redis catalog gets from one Lua script.
type Command = Box<dyn FnOnce(&mut State) + Send>;

/// The in-memory catalog double.
///
/// Its state has a single owner: an actor task, started by the first
/// operation on the runtime that operation runs on, and shared by every
/// clone. The catalog must not outlive that runtime; afterwards every
/// operation fails closed.
#[derive(Clone, Default)]
pub struct MemoryCatalog {
    actor: Arc<OnceLock<mpsc::Sender<Command>>>,
}

async fn run_catalog(mut commands: mpsc::Receiver<Command>) {
    let mut state = State::default();
    while let Some(command) = commands.recv().await {
        command(&mut state);
    }
}

#[derive(Clone, Default)]
struct State {
    tenants: HashMap<Uuid, crate::TenantRecord>,
    users: HashMap<Uuid, crate::UserRecord>,
    identities: HashMap<(String, String), PrincipalIdentity>,
    memberships: HashMap<(Uuid, Uuid), MembershipRecord>,
    devices: HashMap<(Uuid, Uuid), FixtureDevice>,
    device_versions: HashMap<(Uuid, Uuid), u64>,
    credentials: HashMap<(Uuid, Uuid, Uuid), CredentialRecord>,
    services: HashMap<(Uuid, Uuid, Uuid), ServiceRecord>,
    grants: HashMap<(Uuid, Uuid, Uuid, Uuid), MemoryGrant>,
    owners: HashMap<(Uuid, Uuid), OwnerClaim>,
    owner_epochs: HashMap<(Uuid, Uuid), u64>,
    attachment_tickets: HashMap<String, MemoryAttachmentTicket>,
    signed_memberships: Vec<SignedMembershipRecord>,
    /// Relay liveness beacons by `(incarnation, node)`: the boot identifier
    /// and the monotonic instant it lapses.  Bounded by the nodes that wrote
    /// one; a lapsed entry is dropped by the next write or read of its key.
    relay_beacons: HashMap<(String, String), (String, std::time::Instant)>,
    /// Graceful-departure markers, keyed and bounded as the beacons are.
    relay_departures: HashMap<(String, String), (String, std::time::Instant)>,
    /// Node boot fences (task row M6-C40), keyed and bounded as the beacons
    /// are: the one boot of the node that may write an owner record.
    node_fences: HashMap<(String, String), (String, std::time::Instant)>,
}

/// The live fence of `(incarnation, node)`, as the Redis owner scripts read
/// it: a lapsed fence is absent.
fn live_node_fence<'a>(state: &'a State, incarnation: &str, node_id: &str) -> Option<&'a str> {
    state
        .node_fences
        .get(&(incarnation.to_owned(), node_id.to_owned()))
        .filter(|(_, lapses)| *lapses > std::time::Instant::now())
        .map(|(boot_id, _)| boot_id.as_str())
}

/// Whether an owner write by `boot_id` is refused: its node fence exists and
/// names another boot.
fn node_fenced(state: &State, incarnation: &str, node_id: &str, boot_id: &str) -> bool {
    live_node_fence(state, incarnation, node_id).is_some_and(|fence| fence != boot_id)
}

#[derive(Clone)]
struct MemoryGrant {
    spec: GrantSpec,
    revision: u64,
}

#[derive(Clone)]
struct MemoryAttachmentTicket {
    binding: crate::AttachmentTicketBinding,
    expires_at: DateTime<Utc>,
}

impl MemoryCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the in-process membership directory used by runtime tests and
    /// embedding callers.  Signature verification remains outside the catalog
    /// boundary, just as it is for Redis.
    pub async fn set_signed_memberships(
        &self,
        records: Vec<SignedMembershipRecord>,
    ) -> Result<(), CatalogError> {
        if records.len() > MAX_SIGNED_MEMBERSHIP_RECORDS {
            return Err(CatalogError::InvalidInput("signed membership count"));
        }
        self.with_state(move |state| {
            state.signed_memberships = records;
            Ok(())
        })
        .await
    }

    /// Panics if the catalog's actor is gone (the catalog outlived the
    /// runtime it was first used on): an empty fixture would read as an
    /// empty catalog.
    pub async fn snapshot_fixture(&self) -> CatalogFixture {
        self.with_state(|state| Ok(Self::fixture_of(state)))
            .await
            .expect("in-memory catalog actor is running")
    }

    fn fixture_of(state: &State) -> CatalogFixture {
        CatalogFixture {
            tenants: state.tenants.values().cloned().collect(),
            users: state.users.values().cloned().collect(),
            identities: state.identities.values().cloned().collect(),
            memberships: state.memberships.values().cloned().collect(),
            devices: state.devices.values().cloned().collect(),
            credentials: state.credentials.values().cloned().collect(),
            services: state
                .services
                .values()
                .cloned()
                .map(ServiceRecord::into_spec)
                .collect(),
            grants: state
                .grants
                .values()
                .map(|grant| grant.spec.clone())
                .collect(),
        }
    }

    fn validate_and_apply(state: &mut State, fixture: &CatalogFixture) -> Result<(), CatalogError> {
        for tenant in &fixture.tenants {
            state.tenants.insert(tenant.tenant_id, tenant.clone());
        }
        for user in &fixture.users {
            state.users.insert(user.user_id, user.clone());
        }
        for identity in &fixture.identities {
            if !state.users.contains_key(&identity.user_id)
                || !valid_principal_identity(&identity.issuer, &identity.subject)
            {
                return Err(CatalogError::InvalidInput(
                    "identity user, issuer, or subject",
                ));
            }
            state.identities.insert(
                (identity.issuer.clone(), identity.subject.clone()),
                identity.clone(),
            );
        }
        for membership in &fixture.memberships {
            if !state.tenants.contains_key(&membership.tenant_id)
                || !state.users.contains_key(&membership.user_id)
            {
                return Err(CatalogError::InvalidInput("membership tenant or user"));
            }
            state.memberships.insert(
                (membership.tenant_id, membership.user_id),
                membership.clone(),
            );
        }
        for device in &fixture.devices {
            if !state.tenants.contains_key(&device.tenant_id)
                || !state
                    .memberships
                    .contains_key(&(device.tenant_id, device.owner_user_id))
            {
                return Err(CatalogError::InvalidInput(
                    "device tenant or owner membership",
                ));
            }
            let key = (device.tenant_id, device.device_id);
            let existed = state.devices.insert(key, device.clone()).is_some();
            let version = state.device_versions.entry(key).or_insert(1);
            if existed {
                *version = version
                    .checked_add(1)
                    .ok_or(CatalogError::RevisionOverflow)?;
            }
        }
        for credential in &fixture.credentials {
            if state.credentials.iter().any(|(key, existing)| {
                key != &(
                    credential.tenant_id,
                    credential.device_id,
                    credential.credential_id,
                ) && existing.spki_fingerprint == credential.spki_fingerprint
            }) {
                return Err(CatalogError::Conflict("duplicate SPKI fingerprint"));
            }
            if !state
                .devices
                .contains_key(&(credential.tenant_id, credential.device_id))
                || !valid_fingerprint(&credential.spki_fingerprint)
                || credential.expires_at <= credential.not_before
            {
                return Err(CatalogError::InvalidInput(
                    "credential binding or fingerprint",
                ));
            }
            state.credentials.insert(
                (
                    credential.tenant_id,
                    credential.device_id,
                    credential.credential_id,
                ),
                credential.clone(),
            );
        }
        for service in &fixture.services {
            if !state
                .devices
                .contains_key(&(service.tenant_id, service.device_id))
                || service.service_type.trim().is_empty()
            {
                return Err(CatalogError::InvalidInput("service device or type"));
            }
            state.services.insert(
                (service.tenant_id, service.device_id, service.service_id),
                service.clone().into_record(),
            );
        }
        for grant in &fixture.grants {
            let service_key = (grant.tenant_id, grant.device_id, grant.service_id);
            if !state
                .memberships
                .contains_key(&(grant.tenant_id, grant.principal_id))
                || !state
                    .devices
                    .contains_key(&(grant.tenant_id, grant.device_id))
                || !state.services.contains_key(&service_key)
            {
                return Err(CatalogError::InvalidInput("grant tenant relationship"));
            }
            let key = (
                grant.tenant_id,
                grant.principal_id,
                grant.device_id,
                grant.service_id,
            );
            let revision = state.grants.get(&key).map_or(0, |old| old.revision);
            let revision = revision
                .checked_add(1)
                .ok_or(CatalogError::RevisionOverflow)?;
            state.grants.insert(
                key,
                MemoryGrant {
                    spec: grant.clone(),
                    revision,
                },
            );
        }
        Ok(())
    }

    fn resolve_device_in(
        state: &State,
        spki_fingerprint: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceIdentity>, CatalogError> {
        for credential in state.credentials.values() {
            if credential.spki_fingerprint != spki_fingerprint
                || !credential.active
                || credential.revoked_at.is_some()
                || credential.expires_at <= at
            {
                continue;
            }
            let Some(device) = state
                .devices
                .get(&(credential.tenant_id, credential.device_id))
            else {
                continue;
            };
            if !device.active {
                continue;
            }
            // The same order as the Redis script: refused states first, and a
            // not-yet-valid credential is a retryable conflict, not `None`.
            if credential.not_before > at {
                return Err(CatalogError::Conflict(crate::RESOLVE_NOT_YET_VALID));
            }
            let owner_epoch = state
                .owner_epochs
                .get(&(credential.tenant_id, credential.device_id))
                .copied()
                .unwrap_or(0);
            return Ok(Some(DeviceIdentity {
                tenant_id: credential.tenant_id,
                device_id: credential.device_id,
                owner_user_id: device.owner_user_id,
                credential_id: credential.credential_id,
                spki_fingerprint: credential.spki_fingerprint.clone(),
                credential_not_before: credential.not_before,
                expires_at: credential.expires_at,
                credential_revoked_at: credential.revoked_at,
                device_active: device.active,
                credential_active: credential.active,
                device_version: state
                    .device_versions
                    .get(&(credential.tenant_id, credential.device_id))
                    .copied()
                    .unwrap_or(1),
                owner_epoch,
                last_seen_at: device.last_seen_at,
            }));
        }
        Ok(None)
    }

    fn resolve_consumer_in(
        state: &State,
        key: &(String, String),
        tenant_id: Option<Uuid>,
    ) -> Result<Option<AuthenticatedConsumer>, CatalogError> {
        let Some(identity) = state.identities.get(key) else {
            return Ok(None);
        };
        let memberships = state
            .memberships
            .values()
            .filter(|membership| {
                membership.user_id == identity.user_id
                    && membership.active
                    && state
                        .tenants
                        .get(&membership.tenant_id)
                        .is_some_and(|tenant| tenant.active)
                    && tenant_id.is_none_or(|requested| requested == membership.tenant_id)
            })
            .collect::<Vec<_>>();
        match memberships.as_slice() {
            [] => Ok(None),
            [membership] => Ok(Some(AuthenticatedConsumer {
                tenant_id: membership.tenant_id,
                principal_id: identity.user_id,
            })),
            _ => Err(CatalogError::Conflict(
                "consumer requires an explicit tenant selection",
            )),
        }
    }

    fn authorize_in(
        state: &State,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        read_started_at: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Result<Option<GrantSnapshot>, CatalogError> {
        if !active_membership(state, principal.tenant_id, principal.principal_id) {
            return Ok(None);
        }
        let Some(device) = state.devices.get(&(principal.tenant_id, device_id)) else {
            return Ok(None);
        };
        if !device.active {
            return Ok(None);
        }
        let Some(service) = state
            .services
            .get(&(principal.tenant_id, device_id, service_id))
        else {
            return Ok(None);
        };
        if !service.active {
            return Ok(None);
        }
        let Some(grant) = state.grants.get(&(
            principal.tenant_id,
            principal.principal_id,
            device_id,
            service_id,
        )) else {
            return Ok(None);
        };
        if !grant.spec.active || grant.spec.expires_at.is_some_and(|expiry| expiry <= at) {
            return Ok(None);
        }
        let mut valid_until = read_started_at + Duration::seconds(5);
        if let Some(expiry) = grant.spec.expires_at {
            valid_until = valid_until.min(expiry);
        }
        if valid_until <= at {
            return Ok(None);
        }
        Ok(Some(GrantSnapshot {
            tenant_id: principal.tenant_id,
            principal_id: principal.principal_id,
            device_id,
            service_id,
            revision: grant.revision,
            permissions: grant.spec.permissions.clone(),
            constraints: grant.spec.constraints.clone(),
            valid_until,
            read_started_at,
        }))
    }

    fn list_devices_in(
        state: &State,
        principal: &AuthenticatedConsumer,
        filter: &DeviceListFilter,
        at: DateTime<Utc>,
    ) -> Result<Vec<DeviceSummary>, CatalogError> {
        if !active_membership(state, principal.tenant_id, principal.principal_id) {
            return Ok(Vec::new());
        }
        let mut result = Vec::new();
        for device in state.devices.values() {
            if device.tenant_id != principal.tenant_id
                || (!filter.include_inactive && !device.active)
                || filter
                    .owner_user_id
                    .is_some_and(|owner| owner != device.owner_user_id)
            {
                continue;
            }
            let mut services = Vec::new();
            let mut max_revision = 0;
            for service in state.services.values().filter(|service| {
                service.tenant_id == principal.tenant_id
                    && service.device_id == device.device_id
                    && filter.service_id.is_none_or(|id| id == service.service_id)
                    && (filter.include_inactive || service.active)
            }) {
                let Some(grant) = state.grants.get(&(
                    principal.tenant_id,
                    principal.principal_id,
                    device.device_id,
                    service.service_id,
                )) else {
                    continue;
                };
                if !grant.spec.active || grant.spec.expires_at.is_some_and(|expiry| expiry <= at) {
                    continue;
                }
                max_revision = max_revision.max(grant.revision);
                services.push(service.clone());
            }
            if !services.is_empty() {
                result.push(DeviceSummary {
                    tenant_id: device.tenant_id,
                    device_id: device.device_id,
                    owner_user_id: device.owner_user_id,
                    display_name: device.display_name.clone(),
                    active: device.active,
                    last_seen_at: device.last_seen_at,
                    services,
                    grant_revision: max_revision,
                });
            }
        }
        result.sort_by_key(|device| device.device_id);
        Ok(result)
    }

    /// Run `operation` on the actor, alone, and return its result.
    async fn with_state<F, T>(&self, operation: F) -> Result<T, CatalogError>
    where
        F: FnOnce(&mut State) -> Result<T, CatalogError> + Send + 'static,
        T: Send + 'static,
    {
        let actor = self.actor.get_or_init(|| {
            let (actor, commands) = mpsc::channel(COMMAND_QUEUE_BOUND);
            tokio::spawn(run_catalog(commands));
            actor
        });
        let (reply, outcome) = oneshot::channel();
        actor
            .send(Box::new(move |state| {
                let _ = reply.send(operation(state));
            }))
            .await
            .map_err(|_| ACTOR_GONE)?;
        outcome.await.map_err(|_| ACTOR_GONE)?
    }
}

/// Task row M6-C63: a successful owner claim or renewal is the device being
/// seen at `now`, as the Redis catalog's claim and renew scripts record it.
fn mark_seen(state: &mut State, key: (Uuid, Uuid), now: DateTime<Utc>) {
    if let Some(device) = state.devices.get_mut(&key) {
        device.last_seen_at = Some(now);
    }
}

#[async_trait]
impl Catalog for MemoryCatalog {
    async fn resolve_device(
        &self,
        spki_fingerprint: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceIdentity>, CatalogError> {
        if !valid_fingerprint(spki_fingerprint) {
            return Ok(None);
        }
        let spki_fingerprint = spki_fingerprint.to_owned();
        self.with_state(move |state| Self::resolve_device_in(state, &spki_fingerprint, at))
            .await
    }

    async fn resolve_consumer(
        &self,
        issuer: &str,
        subject: &str,
        tenant_id: Option<Uuid>,
    ) -> Result<Option<AuthenticatedConsumer>, CatalogError> {
        if !valid_principal_identity(issuer, subject) {
            return Ok(None);
        }
        let key = (issuer.to_owned(), subject.to_owned());
        self.with_state(move |state| Self::resolve_consumer_in(state, &key, tenant_id))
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
        if read_started_at > at {
            return Err(CatalogError::InvalidInput("authorization read start"));
        }
        let principal = principal.clone();
        self.with_state(move |state| {
            Self::authorize_in(
                state,
                &principal,
                device_id,
                service_id,
                read_started_at,
                at,
            )
        })
        .await
    }

    async fn list_devices_filtered(
        &self,
        principal: &AuthenticatedConsumer,
        filter: &DeviceListFilter,
        at: DateTime<Utc>,
    ) -> Result<Vec<DeviceSummary>, CatalogError> {
        let principal = principal.clone();
        let filter = filter.clone();
        self.with_state(move |state| Self::list_devices_in(state, &principal, &filter, at))
            .await
    }

    async fn upsert_grant(&self, spec: &GrantSpec) -> Result<GrantSnapshot, CatalogError> {
        let now = Utc::now();
        if spec.expires_at.is_some_and(|expiry| expiry <= now) {
            return Err(CatalogError::InvalidInput("grant expiry"));
        }
        let key = (
            spec.tenant_id,
            spec.principal_id,
            spec.device_id,
            spec.service_id,
        );
        let spec = spec.clone();
        self.with_state(move |state| {
            if !active_membership(state, spec.tenant_id, spec.principal_id)
                || !state
                    .devices
                    .contains_key(&(spec.tenant_id, spec.device_id))
                || !state
                    .services
                    .get(&(spec.tenant_id, spec.device_id, spec.service_id))
                    .is_some_and(|service| service.active)
            {
                return Err(CatalogError::InvalidInput("grant tenant relationship"));
            }
            let revision = state.grants.get(&key).map_or(0, |grant| grant.revision);
            let revision = revision
                .checked_add(1)
                .ok_or(CatalogError::RevisionOverflow)?;
            state.grants.insert(
                key,
                MemoryGrant {
                    spec: spec.clone(),
                    revision,
                },
            );
            let valid_until = spec
                .expires_at
                .map_or(now + Duration::seconds(5), |expiry| {
                    (now + Duration::seconds(5)).min(expiry)
                });
            Ok(GrantSnapshot {
                tenant_id: spec.tenant_id,
                principal_id: spec.principal_id,
                device_id: spec.device_id,
                service_id: spec.service_id,
                revision,
                permissions: spec.permissions.clone(),
                constraints: spec.constraints.clone(),
                valid_until,
                read_started_at: now,
            })
        })
        .await
    }

    async fn revoke_grant(
        &self,
        tenant_id: Uuid,
        principal_id: Uuid,
        device_id: Uuid,
        service_id: Uuid,
        _at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        self.with_state(move |state| {
            let key = (tenant_id, principal_id, device_id, service_id);
            let Some(grant) = state.grants.get_mut(&key) else {
                return Err(CatalogError::NotFound);
            };
            grant.revision = grant
                .revision
                .checked_add(1)
                .ok_or(CatalogError::RevisionOverflow)?;
            grant.spec.active = false;
            Ok(grant.revision)
        })
        .await
    }

    async fn revoke_device(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        self.with_state(move |state| {
            let key = (tenant_id, device_id);
            if !state.devices.contains_key(&key) {
                return Err(CatalogError::NotFound);
            }
            let next_version = state
                .device_versions
                .get(&key)
                .copied()
                .unwrap_or(1)
                .checked_add(1)
                .ok_or(CatalogError::RevisionOverflow)?;
            let next_epoch = state
                .owner_epochs
                .get(&key)
                .copied()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or(CatalogError::RevisionOverflow)?;
            for grant in state.grants.values().filter(|grant| {
                grant.spec.tenant_id == tenant_id && grant.spec.device_id == device_id
            }) {
                if grant.revision == u64::MAX {
                    return Err(CatalogError::RevisionOverflow);
                }
            }
            state
                .devices
                .get_mut(&key)
                .expect("device checked above")
                .active = false;
            state.device_versions.insert(key, next_version);
            state.owner_epochs.insert(key, next_epoch);
            state.owners.remove(&key);
            state.attachment_tickets.retain(|_, ticket| {
                ticket.binding.tenant_id != tenant_id || ticket.binding.device_id != device_id
            });
            for credential in state.credentials.values_mut().filter(|credential| {
                credential.tenant_id == tenant_id && credential.device_id == device_id
            }) {
                credential.active = false;
                credential.revoked_at.get_or_insert(at);
            }
            for grant in state.grants.values_mut().filter(|grant| {
                grant.spec.tenant_id == tenant_id && grant.spec.device_id == device_id
            }) {
                grant.spec.active = false;
                grant.revision = grant
                    .revision
                    .checked_add(1)
                    .ok_or(CatalogError::RevisionOverflow)?;
            }
            Ok(next_version)
        })
        .await
    }

    async fn revoke_credential(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        credential_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        self.with_state(move |state| {
            let key = (tenant_id, device_id, credential_id);
            if !state
                .credentials
                .get(&key)
                .is_some_and(|credential| credential.active)
            {
                return Err(CatalogError::NotFound);
            }
            let device_key = (tenant_id, device_id);
            let next_version = state
                .device_versions
                .get(&device_key)
                .copied()
                .unwrap_or(1)
                .checked_add(1)
                .ok_or(CatalogError::RevisionOverflow)?;
            let credential = state
                .credentials
                .get_mut(&key)
                .expect("credential checked above");
            credential.active = false;
            credential.revoked_at.get_or_insert(at);
            state.device_versions.insert(device_key, next_version);
            Ok(next_version)
        })
        .await
    }

    async fn seed_fixture(&self, fixture: &CatalogFixture) -> Result<(), CatalogError> {
        let fixture = fixture.clone();
        // Applied to a copy and committed only when the whole fixture is
        // valid, in one operation: a refused seed changes nothing.
        self.with_state(move |state| {
            let mut seeded = state.clone();
            Self::validate_and_apply(&mut seeded, &fixture)?;
            *state = seeded;
            Ok(())
        })
        .await
    }

    async fn claim_owner(&self, request: &OwnerClaimRequest) -> Result<OwnerClaim, CatalogError> {
        let now = Utc::now();
        if request.lease_expires_at <= now
            || request.deployment_incarnation.trim().is_empty()
            || request.node_id.trim().is_empty()
            || request.boot_id.trim().is_empty()
            || request.session_id.trim().is_empty()
        {
            return Err(CatalogError::InvalidOwner);
        }
        let request = request.clone();
        self.with_state(move |state| {
            if node_fenced(
                state,
                &request.deployment_incarnation,
                &request.node_id,
                &request.boot_id,
            ) {
                return Err(CatalogError::Conflict(crate::NODE_FENCED));
            }
            if !state
                .devices
                .get(&(request.tenant_id, request.device_id))
                .is_some_and(|device| device.active)
            {
                return Err(CatalogError::NotFound);
            }
            let key = (request.tenant_id, request.device_id);
            if let Some(current) = state.owners.get(&key)
                && current.lease_expires_at > now
            {
                if current.token.deployment_incarnation == request.deployment_incarnation
                    && current.token.node_id == request.node_id
                    && current.token.boot_id == request.boot_id
                    && current.token.session_id == request.session_id
                {
                    let claim = current.clone();
                    mark_seen(state, key, now);
                    return Ok(claim);
                }
                // As in Redis (M6-C40): only an earlier boot of the
                // claimant's own node, and only while the fence names the
                // claimant.
                let reclaimable = current.token.deployment_incarnation
                    == request.deployment_incarnation
                    && current.token.node_id == request.node_id
                    && current.token.boot_id != request.boot_id
                    && live_node_fence(state, &request.deployment_incarnation, &request.node_id)
                        == Some(request.boot_id.as_str());
                if !reclaimable {
                    return Err(CatalogError::OwnerBusy);
                }
            }
            let previous_epoch = state.owner_epochs.get(&key).copied().unwrap_or(0);
            let epoch = previous_epoch
                .checked_add(1)
                .ok_or(CatalogError::RevisionOverflow)?;
            let claim = OwnerClaim {
                token: OwnerToken {
                    deployment_incarnation: request.deployment_incarnation.clone(),
                    tenant_id: request.tenant_id,
                    device_id: request.device_id,
                    node_id: request.node_id.clone(),
                    boot_id: request.boot_id.clone(),
                    session_id: request.session_id.clone(),
                    epoch,
                },
                lease_expires_at: request.lease_expires_at,
            };
            state.owner_epochs.insert(key, epoch);
            state.owners.insert(key, claim.clone());
            mark_seen(state, key, now);
            Ok(claim)
        })
        .await
    }

    async fn renew_owner(
        &self,
        token: &OwnerToken,
        lease_expires_at: DateTime<Utc>,
    ) -> Result<bool, CatalogError> {
        let now = Utc::now();
        if lease_expires_at <= now {
            return Err(CatalogError::InvalidOwner);
        }
        let token = token.clone();
        self.with_state(move |state| {
            if node_fenced(
                state,
                &token.deployment_incarnation,
                &token.node_id,
                &token.boot_id,
            ) {
                return Err(CatalogError::Conflict(crate::NODE_FENCED));
            }
            if !state
                .devices
                .get(&(token.tenant_id, token.device_id))
                .is_some_and(|device| device.active)
            {
                return Ok(false);
            }
            let Some(claim) = state.owners.get_mut(&(token.tenant_id, token.device_id)) else {
                return Ok(false);
            };
            if claim.token != token || claim.lease_expires_at <= now {
                return Ok(false);
            }
            claim.lease_expires_at = lease_expires_at;
            mark_seen(state, (token.tenant_id, token.device_id), now);
            Ok(true)
        })
        .await
    }

    async fn release_owner(&self, token: &OwnerToken) -> Result<bool, CatalogError> {
        let token = token.clone();
        self.with_state(move |state| {
            if node_fenced(
                state,
                &token.deployment_incarnation,
                &token.node_id,
                &token.boot_id,
            ) {
                return Err(CatalogError::Conflict(crate::NODE_FENCED));
            }
            let key = (token.tenant_id, token.device_id);
            // As in Redis, an owner past its lease cannot release (M7-C114).
            let now = Utc::now();
            if state
                .owners
                .get(&key)
                .is_some_and(|claim| claim.token == token && claim.lease_expires_at > now)
            {
                state.owners.remove(&key);
                return Ok(true);
            }
            Ok(false)
        })
        .await
    }

    async fn current_owner(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<Option<OwnerClaim>, CatalogError> {
        self.with_state(move |state| {
            let key = (tenant_id, device_id);
            if !state.devices.get(&key).is_some_and(|device| device.active) {
                return Ok(None);
            }
            if state
                .owners
                .get(&key)
                .is_some_and(|claim| claim.lease_expires_at <= at)
            {
                state.owners.remove(&key);
            }
            Ok(state.owners.get(&key).cloned())
        })
        .await
    }

    async fn issue_attachment_ticket(
        &self,
        request: &AttachmentTicketIssueRequest,
    ) -> Result<AttachmentTicket, CatalogError> {
        let now = Utc::now();
        cluster::validate_ticket_issue(request, &request.owner.deployment_incarnation, now)?;
        let key = (request.tenant_id, request.device_id);
        let request = request.clone();
        self.with_state(move |state| {
            let Some(current) = state.owners.get(&key) else {
                return Err(CatalogError::InvalidOwner);
            };
            if current.token != request.owner || current.lease_expires_at <= now {
                return Err(CatalogError::InvalidOwner);
            }
            state
                .attachment_tickets
                .retain(|_, ticket| ticket.expires_at > now);
            let outstanding = state
                .attachment_tickets
                .values()
                .filter(|ticket| {
                    ticket.binding.tenant_id == request.tenant_id
                        && ticket.binding.device_id == request.device_id
                })
                .count();
            if outstanding >= crate::MAX_ATTACHMENT_TICKETS_PER_DEVICE {
                return Err(CatalogError::Conflict("attachment ticket bound"));
            }
            let ticket = cluster::generate_ticket();
            let digest = cluster::ticket_digest(&ticket);
            state.attachment_tickets.insert(
                digest.clone(),
                MemoryAttachmentTicket {
                    binding: request.binding(),
                    expires_at: request.expires_at,
                },
            );
            Ok(AttachmentTicket {
                ticket,
                locator: crate::AttachmentTicketLocator {
                    tenant_id: request.tenant_id,
                    device_id: request.device_id,
                    digest,
                },
                expires_at: request.expires_at,
            })
        })
        .await
    }

    async fn consume_attachment_ticket(
        &self,
        request: &AttachmentTicketConsumeRequest,
    ) -> Result<ConsumedAttachmentTicket, CatalogError> {
        let binding = request.binding();
        cluster::validate_ticket_consume(
            &binding,
            &request.owner.deployment_incarnation,
            &request.ticket,
        )?;
        let digest = cluster::ticket_digest(&request.ticket);
        self.with_state(move |state| {
            let Some(ticket) = state.attachment_tickets.get(&digest) else {
                return Err(CatalogError::Unauthorized);
            };
            if ticket.expires_at <= Utc::now() || ticket.binding != binding {
                return Err(CatalogError::Unauthorized);
            }
            let ticket = state
                .attachment_tickets
                .remove(&digest)
                .expect("ticket checked above");
            Ok(ConsumedAttachmentTicket {
                binding: ticket.binding,
                expires_at: ticket.expires_at,
            })
        })
        .await
    }

    async fn read_signed_membership(&self) -> Result<Option<SignedMembershipRecord>, CatalogError> {
        self.with_state(|state| Ok(state.signed_memberships.first().cloned()))
            .await
    }

    async fn read_signed_memberships(&self) -> Result<Vec<SignedMembershipRecord>, CatalogError> {
        self.with_state(|state| Ok(state.signed_memberships.clone()))
            .await
    }

    async fn establish_node_fence(
        &self,
        boot: &crate::RelayBeacon,
        ttl: std::time::Duration,
    ) -> Result<(), CatalogError> {
        cluster::validate_node_fence(boot, ttl)?;
        let boot = boot.clone();
        self.with_state(move |state| {
            let now = std::time::Instant::now();
            state.node_fences.retain(|_, (_, lapses)| *lapses > now);
            state.node_fences.insert(
                (boot.deployment_incarnation, boot.node_id),
                (boot.boot_id, now + ttl),
            );
            Ok(())
        })
        .await
    }

    async fn refresh_node_fence(
        &self,
        boot: &crate::RelayBeacon,
        ttl: std::time::Duration,
    ) -> Result<crate::NodeFenceState, CatalogError> {
        cluster::validate_node_fence(boot, ttl)?;
        let boot = boot.clone();
        self.with_state(move |state| {
            if node_fenced(
                state,
                &boot.deployment_incarnation,
                &boot.node_id,
                &boot.boot_id,
            ) {
                return Ok(crate::NodeFenceState::Fenced);
            }
            state.node_fences.insert(
                (boot.deployment_incarnation, boot.node_id),
                (boot.boot_id, std::time::Instant::now() + ttl),
            );
            Ok(crate::NodeFenceState::Held)
        })
        .await
    }

    async fn read_node_fence(
        &self,
        boot: &crate::RelayBeacon,
    ) -> Result<crate::NodeFenceState, CatalogError> {
        cluster::validate_relay_beacon_identity(boot)?;
        let boot = boot.clone();
        self.with_state(move |state| {
            Ok(
                if node_fenced(
                    state,
                    &boot.deployment_incarnation,
                    &boot.node_id,
                    &boot.boot_id,
                ) {
                    crate::NodeFenceState::Fenced
                } else {
                    crate::NodeFenceState::Held
                },
            )
        })
        .await
    }

    async fn clear_node_fence(&self, boot: &crate::RelayBeacon) -> Result<bool, CatalogError> {
        cluster::validate_relay_beacon_identity(boot)?;
        let boot = boot.clone();
        self.with_state(move |state| {
            let held = live_node_fence(state, &boot.deployment_incarnation, &boot.node_id)
                == Some(boot.boot_id.as_str());
            if held {
                state
                    .node_fences
                    .remove(&(boot.deployment_incarnation, boot.node_id));
            }
            Ok(held)
        })
        .await
    }

    async fn refresh_relay_beacon(
        &self,
        beacon: &crate::RelayBeacon,
        ttl: std::time::Duration,
    ) -> Result<(), CatalogError> {
        cluster::validate_relay_beacon(beacon, ttl)?;
        let beacon = beacon.clone();
        self.with_state(move |state| {
            // As in Redis (M6-C40): a fenced boot writes no beacon.
            if node_fenced(
                state,
                &beacon.deployment_incarnation,
                &beacon.node_id,
                &beacon.boot_id,
            ) {
                return Err(CatalogError::Conflict(crate::NODE_FENCED));
            }
            let now = std::time::Instant::now();
            state.relay_beacons.retain(|_, (_, lapses)| *lapses > now);
            state
                .relay_departures
                .retain(|_, (_, lapses)| *lapses > now);
            let key = (beacon.deployment_incarnation, beacon.node_id);
            if state
                .relay_departures
                .get(&key)
                .is_some_and(|(boot_id, _)| *boot_id == beacon.boot_id)
            {
                return Err(CatalogError::Conflict(crate::RELAY_DEPARTED));
            }
            state.relay_departures.remove(&key);
            state.relay_beacons.insert(key, (beacon.boot_id, now + ttl));
            Ok(())
        })
        .await
    }

    async fn read_relay_beacon(
        &self,
        deployment_incarnation: &str,
        node_id: &str,
    ) -> Result<Option<String>, CatalogError> {
        cluster::validate_identifier(deployment_incarnation, cluster::MAX_BEACON_IDENTIFIER_BYTES)?;
        cluster::validate_identifier(node_id, cluster::MAX_BEACON_IDENTIFIER_BYTES)?;
        let key = (deployment_incarnation.to_owned(), node_id.to_owned());
        self.with_state(move |state| {
            let now = std::time::Instant::now();
            Ok(state
                .relay_beacons
                .get(&key)
                .filter(|(_, lapses)| *lapses > now)
                .map(|(boot_id, _)| boot_id.clone()))
        })
        .await
    }

    async fn clear_relay_beacon(&self, beacon: &crate::RelayBeacon) -> Result<bool, CatalogError> {
        cluster::validate_relay_beacon_identity(beacon)?;
        let beacon = beacon.clone();
        self.with_state(move |state| {
            let key = (beacon.deployment_incarnation, beacon.node_id);
            let now = std::time::Instant::now();
            let held = state
                .relay_beacons
                .get(&key)
                .is_some_and(|(boot_id, lapses)| *boot_id == beacon.boot_id && *lapses > now);
            if held {
                state.relay_beacons.remove(&key);
            }
            Ok(held)
        })
        .await
    }

    async fn publish_relay_departure(
        &self,
        beacon: &crate::RelayBeacon,
        ttl: std::time::Duration,
    ) -> Result<(), CatalogError> {
        cluster::validate_relay_beacon(beacon, ttl)?;
        let beacon = beacon.clone();
        self.with_state(move |state| {
            // As in Redis (M6-C40): a fenced boot announces nothing.
            if node_fenced(
                state,
                &beacon.deployment_incarnation,
                &beacon.node_id,
                &beacon.boot_id,
            ) {
                return Err(CatalogError::Conflict(crate::NODE_FENCED));
            }
            let key = (beacon.deployment_incarnation, beacon.node_id);
            let now = std::time::Instant::now();
            if state
                .relay_beacons
                .get(&key)
                .is_some_and(|(boot_id, _)| *boot_id == beacon.boot_id)
            {
                state.relay_beacons.remove(&key);
            }
            state
                .relay_departures
                .insert(key, (beacon.boot_id, now + ttl));
            Ok(())
        })
        .await
    }

    async fn clear_relay_departure(
        &self,
        deployment_incarnation: &str,
        node_id: &str,
    ) -> Result<bool, CatalogError> {
        cluster::validate_identifier(deployment_incarnation, cluster::MAX_BEACON_IDENTIFIER_BYTES)?;
        cluster::validate_identifier(node_id, cluster::MAX_BEACON_IDENTIFIER_BYTES)?;
        let key = (deployment_incarnation.to_owned(), node_id.to_owned());
        self.with_state(move |state| {
            let now = std::time::Instant::now();
            Ok(state
                .relay_departures
                .remove(&key)
                .is_some_and(|(_, lapses)| lapses > now))
        })
        .await
    }

    async fn read_relay_presence(
        &self,
        deployment_incarnation: &str,
        node_id: &str,
    ) -> Result<crate::RelayPresence, CatalogError> {
        cluster::validate_identifier(deployment_incarnation, cluster::MAX_BEACON_IDENTIFIER_BYTES)?;
        cluster::validate_identifier(node_id, cluster::MAX_BEACON_IDENTIFIER_BYTES)?;
        let key = (deployment_incarnation.to_owned(), node_id.to_owned());
        self.with_state(move |state| {
            let now = std::time::Instant::now();
            let live = |map: &HashMap<(String, String), (String, std::time::Instant)>| {
                map.get(&key)
                    .filter(|(_, lapses)| *lapses > now)
                    .map(|(boot_id, _)| boot_id.clone())
            };
            Ok(crate::RelayPresence {
                beacon: live(&state.relay_beacons),
                departed: live(&state.relay_departures),
            })
        })
        .await
    }
}

impl ServiceSpec {
    fn into_record(self) -> ServiceRecord {
        ServiceRecord {
            tenant_id: self.tenant_id,
            device_id: self.device_id,
            service_id: self.service_id,
            service_type: self.service_type,
            display_name: self.display_name,
            capabilities: self.capabilities,
            version: self.version,
            active: self.active,
        }
    }
}

impl ServiceRecord {
    fn into_spec(self) -> ServiceSpec {
        ServiceSpec {
            tenant_id: self.tenant_id,
            device_id: self.device_id,
            service_id: self.service_id,
            service_type: self.service_type,
            display_name: self.display_name,
            capabilities: self.capabilities,
            version: self.version,
            active: self.active,
        }
    }
}

fn active_membership(state: &State, tenant_id: Uuid, user_id: Uuid) -> bool {
    state
        .memberships
        .get(&(tenant_id, user_id))
        .is_some_and(|membership| {
            membership.active
                && state
                    .tenants
                    .get(&tenant_id)
                    .is_some_and(|tenant| tenant.active)
        })
}

pub(crate) fn valid_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}
