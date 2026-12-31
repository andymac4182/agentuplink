//! Durable tenant-scoped identity and authorization records for the relay.
//!
//! The catalog is deliberately narrower than the relay runtime.  It answers
//! identity, grant, and ownership questions and does not own sockets, stream
//! buffers, or adapter state. Every record is tenant-qualified in the
//! authoritative Redis namespace.

pub use tunnel_authority_core::clock;
mod caller;
mod caller_compat;
mod cluster;
mod error;
mod memory;
mod oidc;
pub use tunnel_authority_core::recovery;
mod redis;
mod types;

pub use caller::{
    CallerAuth, CallerAuthError, CallerAuthLimits, CallerAuthPolicy, CallerCredentialRules,
    CallerCredentialSource, CallerCredentials, CallerIdentityProvider, CallerProviderMetadata,
    CallerRequestContext, CallerRoute, CallerVerificationError, CallerVerificationFuture,
    CallerVerificationRequest, CredentialRequirement, DelegationPolicy,
    MAX_CALLER_CREDENTIAL_BYTES, TrustedCallerContext, UpgradeRequirement,
};
pub use caller_compat::{
    CallerAuthenticator, CallerVerifier, RequestCredentials, VerifiedCaller,
    has_request_credentials, is_request_credential,
};
pub use cluster::{attachment_locator_matches, ticket_digest};
pub use error::{
    CatalogConnectionError, CatalogConnectionFailure, CatalogConnectionLane,
    CatalogConnectionStage, CatalogDatabaseError, CatalogDatabaseErrorKind, CatalogError,
    UnknownWriteCause,
};
pub use memory::MemoryCatalog;
pub use oidc::{
    ApprovedJwk, CallerKey, DEFAULT_OIDC_LEEWAY_SECONDS, MAX_OIDC_LEEWAY_SECONDS, OidcConfig,
    OidcError, OidcKeyPublisher, OidcVerifier, ValidatedAccessToken, ValidatedClaims,
};
pub use recovery::{
    RecoveryApproval, RecoveryApprovalIssuer, RecoveryApprovalVerifier, RecoveryError,
    RecoveryPolicy, SignedRecoveryApproval, TrustedRecoveryKey, VerifiedRecoveryApproval,
};
pub use redis::{
    AddressAccess, AddressAddition, DurableCatalogObservation, LANE_CONNECTIONS, LivePeerLease,
    MAX_ADDRESS_NAME, MAX_PEER_LEASE_TTL, MAX_PEER_LEASES, MAX_REDIS_NAMESPACE_BYTES, PeerLease,
    PublicAddress, REDIS_OPERATION_TIMEOUT, RedisCatalog, RedisClusterConfig,
    RedisClusterNamespaceConfig, RedisLaneCarrier, RedisLaneDiagnostics, RedisMembershipPublisher,
    RedisRunRebind, RedisTlsOptions, RedisTransport, RedisTransportDiagnostics, RestartWitness,
    redis_partition_prefix, validate_device_addition, validate_redis_namespace,
    validate_service_addition, validate_user_addition,
};
pub use tunnel_authority_core::{
    CallerContextError, CallerKind, CallerPrincipal, MAX_CALLER_ISSUER_NAMESPACES,
    MAX_CALLER_PERMISSION_BYTES, MAX_CALLER_PERMISSIONS, VerifiedCaller as VerifiedCallerContext,
    VerifiedTransportIdentity,
};
pub use types::{
    AttachmentPurpose, AttachmentTicket, AttachmentTicketBinding, AttachmentTicketConsumeRequest,
    AttachmentTicketIssueRequest, AttachmentTicketLocator, AuthenticatedConsumer, CatalogFixture,
    ConsumedAttachmentTicket, CredentialId, CredentialRecord, DeviceChallengeSnapshot,
    DeviceChangeMark, DeviceChanges, DeviceId, DeviceIdentity, DeviceKeyReplacement,
    DeviceListFilter, DeviceQuery, DeviceService, DeviceStanding, DeviceSummary, FixtureDevice,
    GrantConstraints, GrantRevision, GrantSnapshot, GrantSpec, MAX_ATTACHMENT_TICKETS_PER_DEVICE,
    MAX_CHECKED_CANDIDATES, MAX_DEVICE_STANDINGS, MAX_NODE_FENCE_TTL, MAX_RELAY_BEACON_TTL,
    MAX_SIGNED_MEMBERSHIP_BYTES, MAX_SIGNED_MEMBERSHIP_RECORDS, MIN_NODE_FENCE_TTL,
    MIN_RELAY_BEACON_TTL, MembershipRecord, MembershipRole, NodeFenceState, OwnerClaim,
    OwnerClaimRequest, OwnerRead, OwnerToken, PermissionSet, PrincipalIdentity, RelayBeacon,
    RelayPresence, ServiceCandidates, ServiceId, ServiceOwnerQuery, ServiceQuery, ServiceRead,
    ServiceRecord, ServiceSpec, SignedMembershipRecord, TenantId, TenantRecord, UserId, UserRecord,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

/// The wall clock for a read that started at `started`. The host can step
/// its clock back between two readings. A catalog refuses a read that ends
/// before it starts, so never report earlier than the start. A later time
/// can only shorten the life of a grant.
#[must_use]
pub fn wall_clock_since(started: DateTime<Utc>) -> DateTime<Utc> {
    Utc::now().max(started)
}

/// A shared, object-safe catalog used by Axum handlers and owner actors.
///
/// Methods intentionally return typed, bounded records rather than backend
/// rows. Implementations must perform authorization and tenant checks in the
/// same authoritative operation where possible.
#[async_trait]
pub trait Catalog: Send + Sync {
    /// Return the Redis-backed peer registry when this erased catalog is a
    /// [`RedisCatalog`]. Embedded runtimes use this hook to share the already
    /// connected, incarnation-bound catalog instead of opening another Redis
    /// connection. Process-local catalogs keep the default `None`.
    fn redis_peer_registry(self: std::sync::Arc<Self>) -> Option<std::sync::Arc<RedisCatalog>> {
        None
    }

    /// Resolve a certificate's SPKI fingerprint to its currently usable
    /// device credential.  Expired, revoked, disabled, and unknown credentials
    /// resolve to `Ok(None)` so callers cannot accidentally treat them as live.
    ///
    /// A credential that is otherwise usable but whose `not_before` is still
    /// ahead of `at` is `Err(CatalogError::Conflict(RESOLVE_NOT_YET_VALID))`,
    /// not `Ok(None)`: it is a clock disagreement that heals by itself, and a
    /// relay must not report it to the device as a refused identity (review of
    /// task row M6-C32).
    async fn resolve_device(
        &self,
        spki_fingerprint: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceIdentity>, CatalogError>;

    /// Compatibility spelling for TLS/device-listener call sites.  It is a
    /// default alias so the catalog has one authoritative implementation.
    async fn resolve_credential(
        &self,
        spki_fingerprint: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceIdentity>, CatalogError> {
        self.resolve_device(spki_fingerprint, at).await
    }

    /// Resolve an issuer/subject identity into one tenant membership.  A
    /// caller supplying `tenant_id` must be checked against the durable
    /// membership; the token's optional tenant claim is never consulted.
    async fn resolve_consumer(
        &self,
        issuer: &str,
        subject: &str,
        tenant_id: Option<Uuid>,
    ) -> Result<Option<AuthenticatedConsumer>, CatalogError>;

    /// Resolve the actual caller before looking at a service. A catalog may
    /// also return a fresh selection snapshot in the same operation. The
    /// service must never disambiguate the caller or authorize dispatch.
    async fn resolve_consumer_for_service(
        &self,
        issuer: &str,
        subject: &str,
        tenant_id: Option<Uuid>,
        _query: ServiceQuery<'_>,
        _read_started_at: DateTime<Utc>,
    ) -> Result<Option<(AuthenticatedConsumer, Option<ServiceRead>)>, CatalogError> {
        Ok(self
            .resolve_consumer(issuer, subject, tenant_id)
            .await?
            .map(|consumer| (consumer, None)))
    }

    /// Take an authorization snapshot whose validity is bounded from the
    /// authoritative read start.  `read_started_at` is supplied by the caller
    /// so a relay can anchor its monotonic deadline before queueing work.
    async fn authorize(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        read_started_at: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Result<Option<GrantSnapshot>, CatalogError>;

    /// Check invocation permission before consulting this device's presence.
    /// A missing outer result means denied. An authorized device with no
    /// current owner is offline. This snapshot is for selection only.
    async fn authorized_owner(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        operation: &str,
        read_started_at: DateTime<Utc>,
    ) -> Result<Option<(GrantSnapshot, Option<OwnerClaim>)>, CatalogError> {
        let Some(grant) = self
            .authorize(
                principal,
                device_id,
                service_id,
                read_started_at,
                wall_clock_since(read_started_at),
            )
            .await?
            .filter(|g| g.permits(principal, device_id, service_id, operation, Utc::now()))
        else {
            return Ok(None);
        };
        let owner = self
            .current_owner(principal.tenant_id, device_id, Utc::now())
            .await?;
        Ok(Some((grant, owner)))
    }

    /// Resolve one device challenge without reusing an earlier decision.
    /// Missing grants, missing owners and unusable credentials have distinct
    /// refusal paths. Backends with an atomic read can override this sequence.
    async fn authorize_device_challenge(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        spki_fingerprint: &str,
        read_started_at: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceChallengeSnapshot>, CatalogError> {
        let Some(grant) = self
            .authorize(principal, device_id, service_id, read_started_at, at)
            .await?
        else {
            return Ok(None);
        };
        let owner = self
            .current_owner(principal.tenant_id, device_id, Utc::now())
            .await?;
        let identity = self
            .resolve_device(spki_fingerprint, Utc::now())
            .await?
            .filter(|identity| {
                identity.tenant_id == principal.tenant_id
                    && identity.device_id == device_id
                    && identity.spki_fingerprint == spki_fingerprint
            });
        Ok(Some(DeviceChallengeSnapshot {
            grant,
            owner,
            identity,
        }))
    }

    /// List only devices visible to the authenticated principal.  The
    /// implementation must not use a caller-supplied tenant field; tenant is
    /// derived from `principal` and repeated in every join predicate.
    async fn list_devices_filtered(
        &self,
        principal: &AuthenticatedConsumer,
        filter: &DeviceListFilter,
        at: DateTime<Utc>,
    ) -> Result<Vec<DeviceSummary>, CatalogError>;

    /// List visible candidates for one service and exit group. An adapter
    /// without an index can return a superset. The relay always validates the
    /// exact group, service profile, invoke permission and live owner.
    async fn exit_group_candidates(
        &self,
        principal: &AuthenticatedConsumer,
        service_id: Uuid,
        _group_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<Vec<DeviceSummary>, CatalogError> {
        self.list_devices_filtered(
            principal,
            &DeviceListFilter {
                service_id: Some(service_id),
                ..DeviceListFilter::default()
            },
            at,
        )
        .await
    }

    /// Read one device from the same principal-filtered visible set as the
    /// default device list. Implementations with a targeted authoritative
    /// lookup may override this method. Custom adapters retain equivalent
    /// behavior by inheriting the bounded list-and-select implementation.
    async fn visible_device(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceSummary>, CatalogError> {
        Ok(self
            .list_devices_filtered(principal, &DeviceListFilter::default(), at)
            .await?
            .into_iter()
            .find(|s| s.tenant_id == principal.tenant_id && s.device_id == device_id))
    }

    /// Read visibility and the exact service grant for a UUID lookup. Keep
    /// visibility separate from permission to invoke a service. An invisible
    /// device or service never returns a grant. Catalogs can evaluate both
    /// records together, still bounded from the start of this read.
    async fn visible_device_and_grant(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        read_started_at: DateTime<Utc>,
    ) -> Result<(Option<DeviceSummary>, Option<GrantSnapshot>), CatalogError> {
        let device = self
            .visible_device(principal, device_id, read_started_at)
            .await?;
        let grant = if device
            .as_ref()
            .is_some_and(|d| d.lists_service(principal.tenant_id, device_id, service_id))
        {
            self.authorize(
                principal,
                device_id,
                service_id,
                read_started_at,
                wall_clock_since(read_started_at),
            )
            .await?
        } else {
            None
        };
        Ok((device, grant))
    }

    /// Compatibility spelling for route handlers that already apply a
    /// principal-derived filter.
    async fn list_devices(
        &self,
        principal: &AuthenticatedConsumer,
        filter: &DeviceListFilter,
        at: DateTime<Utc>,
    ) -> Result<Vec<DeviceSummary>, CatalogError> {
        self.list_devices_filtered(principal, filter, at).await
    }

    /// Apply a grant replacement and atomically advance its revision.
    async fn upsert_grant(&self, spec: &GrantSpec) -> Result<GrantSnapshot, CatalogError>;

    /// Revoke a grant while preserving its monotonic revision row.
    async fn revoke_grant(
        &self,
        tenant_id: Uuid,
        principal_id: Uuid,
        device_id: Uuid,
        service_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError>;

    /// Disable a device and all credentials bound to it.  This is an
    /// administrative mutation and is intentionally tenant-qualified.
    async fn revoke_device(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError>;

    /// Revoke one certificate credential without changing another credential
    /// on the same device.
    async fn revoke_credential(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        credential_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError>;

    /// Seed synthetic records for a local fixture or an administrator-owned
    /// harness.  Production enrollment should use a separately authorized
    /// workflow rather than expose this method as a public route.
    async fn seed_fixture(&self, fixture: &CatalogFixture) -> Result<(), CatalogError>;

    /// Atomically claim a device owner. Redis implementations use a single Lua
    /// operation and the complete owner token contract for fencing.
    async fn claim_owner(&self, request: &OwnerClaimRequest) -> Result<OwnerClaim, CatalogError>;

    /// Renew only the exact current owner token.  A stale owner receives
    /// `Ok(false)` and must stop dispatch.
    async fn renew_owner(
        &self,
        token: &OwnerToken,
        lease_expires_at: DateTime<Utc>,
    ) -> Result<bool, CatalogError>;

    /// Release only an exact owner token.  Cleanup from a stale process cannot
    /// delete a successor's lease.
    async fn release_owner(&self, token: &OwnerToken) -> Result<bool, CatalogError>;

    /// Read the current owner token for diagnostics and direct routing.
    async fn current_owner(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<Option<OwnerClaim>, CatalogError>;

    /// Issue a short-lived, one-use data attachment ticket bound to the
    /// complete owner token and authenticated device key.
    async fn issue_attachment_ticket(
        &self,
        request: &AttachmentTicketIssueRequest,
    ) -> Result<AttachmentTicket, CatalogError>;

    /// Atomically consume one attachment ticket.  Any uncertain Redis result
    /// is surfaced as a database error and callers must fail closed.
    async fn consume_attachment_ticket(
        &self,
        request: &AttachmentTicketConsumeRequest,
    ) -> Result<ConsumedAttachmentTicket, CatalogError>;

    /// Read the latest opaque signed membership bytes.  Verification is owned
    /// by the cluster trust layer and is intentionally absent from this trait.
    async fn read_signed_membership(&self) -> Result<Option<SignedMembershipRecord>, CatalogError>;

    /// Read the bounded opaque signed membership directory.  Each returned
    /// value is one independently signed relay record; the catalog never
    /// verifies or promotes these bytes to trust anchors.
    async fn read_signed_memberships(&self) -> Result<Vec<SignedMembershipRecord>, CatalogError> {
        Ok(self.read_signed_membership().await?.into_iter().collect())
    }

    /// One bounded check that the authority this catalog serves from can
    /// answer now (task row M6-C67).  A single relay's `/readyz` follows it.
    ///
    /// The Redis catalog runs the same active-incarnation and Redis-run check
    /// `serve` applies at startup, on its ordinary lane, so a lost connection
    /// reconnects (and a restarted Redis is re-bound or refused) exactly as a
    /// request's command would.  It never writes.  A process-local catalog
    /// has no external authority and is always available.
    async fn check_authority(&self) -> Result<(), CatalogError> {
        Ok(())
    }

    /// The credential and the owner of this device, both of one moment where
    /// the catalog can. A data connection is let in on this answer.
    async fn device_standing(
        &self,
        device: &DeviceQuery,
        at: DateTime<Utc>,
    ) -> Result<DeviceStanding, CatalogError> {
        let identity = self.resolve_device(&device.spki_fingerprint, at).await?;
        let owner = self
            .current_owner(device.tenant_id, device.device_id, at)
            .await?;
        Ok(DeviceStanding { identity, owner })
    }

    /// The credential and the owner of each of these devices, at most
    /// [`MAX_DEVICE_STANDINGS`], in their order. An error of one device is its
    /// own; without an answer there is one error for all.
    async fn device_standings(
        &self,
        devices: &[DeviceQuery],
        at: DateTime<Utc>,
    ) -> Result<Vec<Result<DeviceStanding, CatalogError>>, CatalogError> {
        let mut standings = Vec::with_capacity(devices.len());
        for device in devices {
            match self.device_standing(device, at).await {
                Err(error) if CatalogError::is_no_answer(&error) => return Err(error),
                read => standings.push(read),
            }
        }
        Ok(standings)
    }

    /// The devices whose record or credential changed after an earlier answer,
    /// in one small read (M6-C900).  Whatever else changed is not in it, and
    /// neither is a credential that ran out: its reader knows when.
    ///
    /// `None` is a catalog that cannot tell, and whose reader has to read each
    /// device again.
    async fn device_changes(
        &self,
        after: Option<&DeviceChangeMark>,
    ) -> Result<Option<DeviceChanges>, CatalogError> {
        let _ = after;
        Ok(None)
    }

    /// The authority's own wall clock, read now (task row M7-C175).  The
    /// relay compares it with its local clock to publish its clock offset.
    ///
    /// The Redis catalog answers Redis `TIME` on its ordinary lane, one
    /// bounded read-only command.  A process-local catalog has no separate
    /// clock and answers `None`.
    async fn authority_time(&self) -> Result<Option<DateTime<Utc>>, CatalogError> {
        Ok(None)
    }

    /// Write or refresh this relay process's liveness beacon with `ttl`
    /// (task row E1-14).
    ///
    /// The beacon is a short-lived coordination key scoped by deployment
    /// incarnation and node, holding the process's boot identifier.  It is
    /// availability evidence only and grants nothing: no implementation may
    /// read it for authorization, ownership, routing or trust.  A newer
    /// process of the same node overwrites its predecessor's beacon.
    ///
    /// A catalog without beacon support refuses, so that a caller can never
    /// mistake "unsupported" for "absent".
    async fn refresh_relay_beacon(
        &self,
        _beacon: &RelayBeacon,
        _ttl: std::time::Duration,
    ) -> Result<(), CatalogError> {
        Err(CatalogError::Conflict(RELAY_BEACON_UNSUPPORTED))
    }

    /// Read the boot identifier of the live beacon for `node_id`, if any.
    ///
    /// `Ok(None)` means the authority answered and holds no unexpired beacon
    /// for that node in that incarnation.  Every other outcome -- a failed or
    /// timed-out read, an inactive incarnation, a changed authority run, an
    /// unsupported catalog -- is an error and is never evidence of absence.
    async fn read_relay_beacon(
        &self,
        _deployment_incarnation: &str,
        _node_id: &str,
    ) -> Result<Option<String>, CatalogError> {
        Err(CatalogError::Conflict(RELAY_BEACON_UNSUPPORTED))
    }

    /// Delete this process's beacon if it still holds this exact boot
    /// identifier.  `Ok(false)` means another boot's beacon, or none, was
    /// there; a successor's beacon is never deleted.
    async fn clear_relay_beacon(&self, _beacon: &RelayBeacon) -> Result<bool, CatalogError> {
        Err(CatalogError::Conflict(RELAY_BEACON_UNSUPPORTED))
    }

    /// Announce a graceful stop (task row E1-33): in one step, write a
    /// departure marker holding this boot identifier with lifetime `ttl` and
    /// delete this exact boot's beacon.  The marker is never permanent.
    ///
    /// After it, [`Self::refresh_relay_beacon`] for the same boot is refused
    /// while the marker lives, so a late refresh cannot resurrect the beacon;
    /// a refresh by any other boot of the node deletes the marker.
    async fn publish_relay_departure(
        &self,
        _beacon: &RelayBeacon,
        _ttl: std::time::Duration,
    ) -> Result<(), CatalogError> {
        Err(CatalogError::Conflict(RELAY_BEACON_UNSUPPORTED))
    }

    /// Delete `node_id`'s departure marker, whatever boot wrote it (task row
    /// E1-33).  A starting relay calls this before it serves anything, so a marker its predecessor
    /// left cannot be read beside a process that answers a probe. The rolling-update feature defers the clear until all ports bind.
    /// `Ok(true)` when a marker was there.
    async fn clear_relay_departure(
        &self,
        _deployment_incarnation: &str,
        _node_id: &str,
    ) -> Result<bool, CatalogError> {
        Err(CatalogError::Conflict(RELAY_BEACON_UNSUPPORTED))
    }

    /// Read a node's beacon and departure marker in one step.  The same
    /// rule as [`Self::read_relay_beacon`]: only an authority that answered
    /// can report either absent.  A catalog without departure markers
    /// reports the beacon alone.
    async fn read_relay_presence(
        &self,
        deployment_incarnation: &str,
        node_id: &str,
    ) -> Result<RelayPresence, CatalogError> {
        Ok(RelayPresence {
            beacon: self
                .read_relay_beacon(deployment_incarnation, node_id)
                .await?,
            departed: None,
        })
    }

    /// Take this node's boot fence for `boot` (task row M6-C40): in one
    /// step, make `boot.boot_id` the only boot of `boot.node_id` that may
    /// write an owner record in `boot.deployment_incarnation`, whatever boot
    /// held the fence before.  A relay process calls this exactly once, at
    /// startup, before it can claim anything; the last process to start
    /// holds the fence.
    ///
    /// The fence is ephemeral, incarnation-scoped coordination state with a
    /// lifetime of `ttl`, extended by [`Self::refresh_node_fence`].  While it
    /// names another boot, `claim_owner`, `renew_owner` and `release_owner`
    /// by this node are refused with [`NODE_FENCED`], and a claim by the
    /// named boot may take over a live record of an earlier boot of the same
    /// node.  A record of another node is never affected.
    ///
    /// Unconditional: the last process of a node to start holds the fence.
    /// It is the only operation that replaces another boot's fence, and a
    /// relay calls it once, at its own start.
    ///
    /// Required of every implementor, with no default: a wrapper that fell
    /// back to "accepted, nothing written" would run a relay that believes
    /// it holds a fence it never took.
    async fn establish_node_fence(
        &self,
        boot: &RelayBeacon,
        ttl: std::time::Duration,
    ) -> Result<(), CatalogError>;

    /// Extend this boot's fence, take it when no fence exists, or learn that
    /// another boot holds it -- in one step.
    ///
    /// Never replaces another boot's fence.  A fence that is absent (it
    /// lapsed, or its holder deleted it when it stopped) becomes the
    /// caller's, which is [`NodeFenceState::Held`]: set-if-absent, so of
    /// several callers that find it absent exactly one holds it afterwards.
    async fn refresh_node_fence(
        &self,
        boot: &RelayBeacon,
        ttl: std::time::Duration,
    ) -> Result<NodeFenceState, CatalogError>;

    /// Read the fence and write nothing: [`NodeFenceState::Fenced`] when it
    /// exists and names another boot, [`NodeFenceState::Held`] when it names
    /// this boot or does not exist.
    async fn read_node_fence(&self, boot: &RelayBeacon) -> Result<NodeFenceState, CatalogError>;

    /// Delete the fence if it still names this exact boot.  `Ok(false)`
    /// means another boot's fence, or none, was there; a successor's fence
    /// is never deleted.
    async fn clear_node_fence(&self, boot: &RelayBeacon) -> Result<bool, CatalogError>;
}

/// The `CatalogError::Conflict` detail of an owner write by a relay boot
/// whose node fence names a newer boot (task row M6-C40).
pub const NODE_FENCED: &str = "relay node fence is held by a newer boot";

/// The `CatalogError::Conflict` detail of a beacon refresh by a boot that
/// has already announced its departure.
pub const RELAY_DEPARTED: &str = "relay has announced its departure";

/// The `CatalogError::Conflict` detail of a catalog without relay beacons.
pub const RELAY_BEACON_UNSUPPORTED: &str = "relay liveness beacon is not supported";

/// The object type used by relay state owners.
pub type SharedCatalog = std::sync::Arc<dyn Catalog>;

/// The bounded authorization lifetime required by the cluster contract.
/// The `CatalogError::Conflict` detail [`Catalog::resolve_device`] returns for
/// a credential that is not valid yet.
pub const RESOLVE_NOT_YET_VALID: &str = "device credential is not yet valid";

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use std::collections::BTreeSet;

    fn fixture() -> CatalogFixture {
        let tenant_a = Uuid::from_u128(1);
        let tenant_b = Uuid::from_u128(2);
        let user_a = Uuid::from_u128(11);
        let user_b = Uuid::from_u128(12);
        let device = Uuid::from_u128(21);
        let service = Uuid::from_u128(31);
        let now = Utc::now();
        CatalogFixture {
            tenants: vec![
                TenantRecord {
                    tenant_id: tenant_a,
                    display_name: "tenant-a".into(),
                    active: true,
                },
                TenantRecord {
                    tenant_id: tenant_b,
                    display_name: "tenant-b".into(),
                    active: true,
                },
            ],
            users: vec![
                UserRecord {
                    user_id: user_a,
                    display_name: "Alice".into(),
                },
                UserRecord {
                    user_id: user_b,
                    display_name: "Bob".into(),
                },
            ],
            identities: vec![
                PrincipalIdentity {
                    issuer: "https://issuer.example".into(),
                    subject: "alice".into(),
                    user_id: user_a,
                },
                PrincipalIdentity {
                    issuer: "https://issuer.example".into(),
                    subject: "bob".into(),
                    user_id: user_b,
                },
            ],
            memberships: vec![
                MembershipRecord {
                    tenant_id: tenant_a,
                    user_id: user_a,
                    role: MembershipRole::Member,
                    active: true,
                },
                MembershipRecord {
                    tenant_id: tenant_b,
                    user_id: user_b,
                    role: MembershipRole::Member,
                    active: true,
                },
            ],
            devices: vec![
                FixtureDevice {
                    tenant_id: tenant_a,
                    device_id: device,
                    owner_user_id: user_a,
                    display_name: "Alice Mac".into(),
                    active: true,
                    last_seen_at: Some(now),
                },
                FixtureDevice {
                    tenant_id: tenant_b,
                    device_id: device,
                    owner_user_id: user_b,
                    display_name: "Bob Mac".into(),
                    active: true,
                    last_seen_at: Some(now),
                },
            ],
            credentials: vec![
                CredentialRecord {
                    tenant_id: tenant_a,
                    device_id: device,
                    credential_id: Uuid::from_u128(41),
                    spki_fingerprint:
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                    serial: Some("a".into()),
                    not_before: now - Duration::seconds(1),
                    expires_at: now + Duration::hours(1),
                    revoked_at: None,
                    active: true,
                },
                CredentialRecord {
                    tenant_id: tenant_b,
                    device_id: device,
                    credential_id: Uuid::from_u128(42),
                    spki_fingerprint:
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                    serial: Some("b".into()),
                    not_before: now - Duration::seconds(1),
                    expires_at: now + Duration::hours(1),
                    revoked_at: None,
                    active: true,
                },
            ],
            services: vec![
                ServiceSpec {
                    tenant_id: tenant_a,
                    device_id: device,
                    service_id: service,
                    service_type: "echo".into(),
                    display_name: "Echo".into(),
                    capabilities: serde_json::json!({"operations":["echo:invoke"]}),
                    version: 1,
                    active: true,
                },
                ServiceSpec {
                    tenant_id: tenant_b,
                    device_id: device,
                    service_id: service,
                    service_type: "echo".into(),
                    display_name: "Echo".into(),
                    capabilities: serde_json::json!({"operations":["echo:invoke"]}),
                    version: 1,
                    active: true,
                },
            ],
            grants: vec![
                GrantSpec {
                    tenant_id: tenant_a,
                    principal_id: user_a,
                    device_id: device,
                    service_id: service,
                    permissions: PermissionSet {
                        operations: BTreeSet::from(["echo:invoke".into()]),
                    },
                    constraints: serde_json::json!({}),
                    expires_at: Some(now + Duration::hours(1)),
                    active: true,
                },
                GrantSpec {
                    tenant_id: tenant_b,
                    principal_id: user_b,
                    device_id: device,
                    service_id: service,
                    permissions: PermissionSet {
                        operations: BTreeSet::from(["echo:invoke".into()]),
                    },
                    constraints: serde_json::json!({}),
                    expires_at: Some(now + Duration::hours(1)),
                    active: true,
                },
            ],
        }
    }

    /// Review of M6-C32: a credential that is not valid *yet* is a
    /// retryable conflict, never `Ok(None)`, which a relay reports to the
    /// device as a refused identity.  Revoked and expired stay `Ok(None)`.
    #[tokio::test]
    async fn memory_catalog_reports_a_not_yet_valid_credential_as_a_conflict() {
        let now = Utc::now();
        let mut early = fixture();
        early.credentials[0].not_before = now + Duration::minutes(10);
        early.credentials[0].expires_at = now + Duration::hours(1);
        let fingerprint = early.credentials[0].spki_fingerprint.clone();
        let catalog = MemoryCatalog::new();
        catalog.seed_fixture(&early).await.unwrap();
        assert!(matches!(
            catalog.resolve_device(&fingerprint, now).await,
            Err(CatalogError::Conflict(RESOLVE_NOT_YET_VALID))
        ));

        let mut expired = fixture();
        expired.credentials[0].not_before = now - Duration::hours(2);
        expired.credentials[0].expires_at = now - Duration::hours(1);
        let catalog = MemoryCatalog::new();
        catalog.seed_fixture(&expired).await.unwrap();
        assert!(matches!(
            catalog
                .resolve_device(&expired.credentials[0].spki_fingerprint, now)
                .await,
            Ok(None)
        ));
    }

    #[tokio::test]
    async fn memory_catalog_keeps_same_ids_isolated_by_tenant() {
        let catalog = MemoryCatalog::new();
        catalog.seed_fixture(&fixture()).await.unwrap();
        let now = Utc::now();
        let alice = catalog
            .resolve_consumer("https://issuer.example", "alice", None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(alice.tenant_id, Uuid::from_u128(1));
        assert!(
            catalog
                .authorize(&alice, Uuid::from_u128(21), Uuid::from_u128(31), now, now)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            catalog
                .authorize(&alice, Uuid::from_u128(21), Uuid::from_u128(31), now, now)
                .await
                .unwrap()
                .unwrap()
                .permissions
                .allows("echo:invoke")
        );
        let bob = AuthenticatedConsumer {
            tenant_id: Uuid::from_u128(2),
            principal_id: Uuid::from_u128(12),
        };
        let visible = catalog
            .list_devices_filtered(&bob, &DeviceListFilter::default(), now)
            .await
            .unwrap();
        assert_eq!(visible.len(), 1);
        let id = visible[0].device_id;
        assert_eq!(
            catalog
                .visible_device(&bob, id, now)
                .await
                .unwrap()
                .as_ref(),
            visible.first()
        );
        assert_eq!(
            catalog
                .visible_device(&bob, Uuid::nil(), now)
                .await
                .unwrap(),
            None
        );
        let wrong_tenant = AuthenticatedConsumer {
            tenant_id: Uuid::from_u128(1),
            principal_id: Uuid::from_u128(12),
        };
        assert_eq!(
            catalog
                .visible_device(&wrong_tenant, id, now)
                .await
                .unwrap(),
            None
        );
        assert!(
            catalog
                .authorize(
                    &wrong_tenant,
                    Uuid::from_u128(21),
                    Uuid::from_u128(31),
                    now,
                    now
                )
                .await
                .unwrap()
                .is_none()
        );
    }

    /// M6-C63: the memory catalog records `last_seen_at` exactly where the
    /// Redis scripts do -- a successful claim and renewal, never a stale one.
    #[tokio::test]
    async fn memory_owner_claim_and_renewal_record_last_seen() {
        let mut records = fixture();
        for device in &mut records.devices {
            device.last_seen_at = None;
        }
        let catalog = MemoryCatalog::new();
        catalog.seed_fixture(&records).await.unwrap();
        let device = &records.devices[0];
        let consumer = catalog
            .resolve_consumer("https://issuer.example", "alice", None)
            .await
            .unwrap()
            .unwrap();
        let seen = || async {
            catalog
                .list_devices_filtered(&consumer, &DeviceListFilter::default(), Utc::now())
                .await
                .unwrap()
                .into_iter()
                .find(|summary| summary.device_id == device.device_id)
                .unwrap()
                .last_seen_at
        };
        assert_eq!(seen().await, None);
        let claim = catalog
            .claim_owner(&OwnerClaimRequest {
                deployment_incarnation: "inc-1".into(),
                tenant_id: device.tenant_id,
                device_id: device.device_id,
                node_id: "node-a".into(),
                boot_id: "boot-a".into(),
                session_id: "session-a".into(),
                lease_expires_at: Utc::now() + Duration::seconds(10),
            })
            .await
            .unwrap();
        let claimed = seen().await.expect("claim records last_seen_at");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        assert!(
            catalog
                .renew_owner(&claim.token, Utc::now() + Duration::seconds(10))
                .await
                .unwrap()
        );
        let renewed = seen().await.expect("renewal keeps it");
        assert!(renewed > claimed);
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let stale = OwnerToken {
            session_id: "stale".into(),
            ..claim.token.clone()
        };
        assert!(
            !catalog
                .renew_owner(&stale, Utc::now() + Duration::seconds(10))
                .await
                .unwrap()
        );
        assert_eq!(seen().await, Some(renewed));
    }

    #[tokio::test]
    async fn default_visibility_and_grant_keep_the_selected_service_and_read_start() {
        let catalog = MemoryCatalog::new();
        let records = fixture();
        catalog.seed_fixture(&records).await.unwrap();
        let grant = &records.grants[0];
        let principal = AuthenticatedConsumer {
            tenant_id: grant.tenant_id,
            principal_id: grant.principal_id,
        };
        let started = Utc::now() - Duration::seconds(2);
        let lookup = |service| {
            catalog.visible_device_and_grant(&principal, grant.device_id, service, started)
        };
        let (visible, authorized) = lookup(grant.service_id).await.unwrap();
        let authorized = authorized.expect("active grant");
        assert_eq!(authorized.read_started_at, started);
        assert!(authorized.valid_until <= started + Duration::seconds(5));
        assert_eq!(authorized.tenant_id, grant.tenant_id);
        assert_eq!(authorized.service_id, grant.service_id);
        assert_eq!(authorized.principal_id, grant.principal_id);
        assert_eq!(lookup(Uuid::nil()).await.unwrap(), (visible, None));
        catalog
            .revoke_grant(
                grant.tenant_id,
                grant.principal_id,
                grant.device_id,
                grant.service_id,
                Utc::now(),
            )
            .await
            .unwrap();
        assert_eq!(lookup(grant.service_id).await.unwrap(), (None, None));
    }

    #[tokio::test]
    async fn default_owner_lookup_requires_a_current_grant_for_the_same_scope() {
        let catalog = MemoryCatalog::new();
        let records = fixture();
        catalog.seed_fixture(&records).await.unwrap();
        let spec = &records.grants[0];
        let principal = AuthenticatedConsumer {
            tenant_id: spec.tenant_id,
            principal_id: spec.principal_id,
        };
        let device = spec.device_id;
        let service = spec.service_id;
        let lookup = |operation| {
            catalog.authorized_owner(&principal, device, service, operation, Utc::now())
        };
        let op = "echo:invoke";
        let (grant, owner) = lookup(op).await.unwrap().expect("authorized but offline");
        assert!(owner.is_none());
        let now = Utc::now();
        assert!(grant.permits(&principal, device, service, op, now));
        assert!(!grant.permits(&principal, Uuid::nil(), service, op, now));
        assert!(!grant.permits(&principal, device, Uuid::nil(), op, now));
        assert!(!grant.permits(&principal, device, service, op, grant.valid_until));
        for (tenant_id, principal_id) in [
            (Uuid::nil(), spec.principal_id),
            (spec.tenant_id, Uuid::nil()),
        ] {
            let wrong = AuthenticatedConsumer {
                tenant_id,
                principal_id,
            };
            assert!(!grant.permits(&wrong, device, service, op, now));
        }
        let claim = catalog
            .claim_owner(&OwnerClaimRequest {
                deployment_incarnation: "inc-1".into(),
                tenant_id: spec.tenant_id,
                device_id: device,
                node_id: "node-a".into(),
                boot_id: "boot-a".into(),
                session_id: "session-a".into(),
                lease_expires_at: now + Duration::seconds(10),
            })
            .await
            .unwrap();
        assert_eq!(lookup(op).await.unwrap().unwrap().1, Some(claim));
        assert!(lookup("http:invoke").await.unwrap().is_none());
        catalog
            .revoke_grant(spec.tenant_id, spec.principal_id, device, service, now)
            .await
            .unwrap();
        assert!(lookup(op).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn default_device_challenge_denies_missing_grant_and_keeps_absent_credential_unusable() {
        let catalog = MemoryCatalog::new();
        let records = fixture();
        catalog.seed_fixture(&records).await.unwrap();
        let grant = &records.grants[0];
        let principal = AuthenticatedConsumer {
            tenant_id: grant.tenant_id,
            principal_id: grant.principal_id,
        };
        let fingerprint = format!("{:064x}", u128::MAX);
        let now = Utc::now();

        assert!(
            catalog
                .authorize_device_challenge(
                    &principal,
                    grant.device_id,
                    Uuid::nil(),
                    &fingerprint,
                    now,
                    now,
                )
                .await
                .unwrap()
                .is_none(),
            "a missing grant must stop the default challenge sequence"
        );

        let snapshot = catalog
            .authorize_device_challenge(
                &principal,
                grant.device_id,
                grant.service_id,
                &fingerprint,
                now,
                now,
            )
            .await
            .unwrap()
            .expect("the grant remains usable without this credential");
        assert!(
            snapshot.identity.is_none(),
            "an absent credential must never produce a usable identity"
        );
    }

    #[tokio::test]
    async fn memory_grant_revisions_and_owner_fencing_are_monotonic() {
        let catalog = MemoryCatalog::new();
        catalog.seed_fixture(&fixture()).await.unwrap();
        let now = Utc::now();
        let spec = fixture().grants.into_iter().next().unwrap();
        let first = catalog.upsert_grant(&spec).await.unwrap();
        let second = catalog.upsert_grant(&spec).await.unwrap();
        assert!(second.revision > first.revision);
        assert_eq!(
            catalog
                .revoke_grant(
                    spec.tenant_id,
                    spec.principal_id,
                    spec.device_id,
                    spec.service_id,
                    now
                )
                .await
                .unwrap(),
            second.revision + 1
        );

        let request = OwnerClaimRequest {
            deployment_incarnation: "inc-1".into(),
            tenant_id: spec.tenant_id,
            device_id: spec.device_id,
            node_id: "node-a".into(),
            boot_id: "boot-a".into(),
            session_id: "session-a".into(),
            lease_expires_at: now + Duration::seconds(1),
        };
        let claim = catalog.claim_owner(&request).await.unwrap();
        let competing = OwnerClaimRequest {
            node_id: "node-b".into(),
            boot_id: "boot-b".into(),
            session_id: "session-b".into(),
            ..request.clone()
        };
        assert!(matches!(
            catalog.claim_owner(&competing).await,
            Err(CatalogError::OwnerBusy)
        ));
        assert!(
            !catalog
                .release_owner(&OwnerToken {
                    node_id: "stale".into(),
                    ..claim.token.clone()
                })
                .await
                .unwrap()
        );
        assert!(catalog.release_owner(&claim.token).await.unwrap());
        let replacement = catalog.claim_owner(&competing).await.unwrap();
        assert!(replacement.token.epoch > claim.token.epoch);
    }

    /// M7-C114: as in Redis, an owner past its lease cannot release, even
    /// while its claim is still stored; a live owner's release is the control.
    #[tokio::test]
    async fn memory_expired_owner_release_is_refused() {
        let catalog = MemoryCatalog::new();
        let fixture = fixture();
        catalog.seed_fixture(&fixture).await.unwrap();
        let request = |session: &str, lease: Duration| OwnerClaimRequest {
            deployment_incarnation: "inc-1".into(),
            tenant_id: fixture.devices[0].tenant_id,
            device_id: fixture.devices[0].device_id,
            node_id: "node-a".into(),
            boot_id: "boot-a".into(),
            session_id: session.into(),
            lease_expires_at: Utc::now() + lease,
        };
        let live = catalog
            .claim_owner(&request("live", Duration::seconds(30)))
            .await
            .unwrap();
        assert!(catalog.release_owner(&live.token).await.unwrap());

        let expiring = catalog
            .claim_owner(&request("expiring", Duration::milliseconds(50)))
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            !catalog.release_owner(&expiring.token).await.unwrap(),
            "an expired owner's release was accepted"
        );
    }

    #[tokio::test]
    async fn memory_device_revocation_fences_owner_and_advances_epoch() {
        let catalog = MemoryCatalog::new();
        let fixture = fixture();
        catalog.seed_fixture(&fixture).await.unwrap();
        let now = Utc::now();
        let device = fixture.devices[0].device_id;
        let tenant = fixture.devices[0].tenant_id;
        let credential = &fixture.credentials[0];
        let claim = catalog
            .claim_owner(&OwnerClaimRequest {
                deployment_incarnation: "revocation-test".into(),
                tenant_id: tenant,
                device_id: device,
                node_id: "node-a".into(),
                boot_id: "boot-a".into(),
                session_id: "session-a".into(),
                lease_expires_at: now + Duration::seconds(10),
            })
            .await
            .unwrap();
        let version_before = catalog
            .resolve_device(&credential.spki_fingerprint, now)
            .await
            .unwrap()
            .unwrap()
            .device_version;

        let version_after = catalog.revoke_device(tenant, device, now).await.unwrap();
        assert!(version_after > version_before);
        assert!(
            catalog
                .current_owner(tenant, device, now)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !catalog
                .renew_owner(&claim.token, now + Duration::seconds(10))
                .await
                .unwrap()
        );
        assert!(matches!(
            catalog
                .claim_owner(&OwnerClaimRequest {
                    deployment_incarnation: "replacement-while-revoked".into(),
                    tenant_id: tenant,
                    device_id: device,
                    node_id: "node-b".into(),
                    boot_id: "boot-b".into(),
                    session_id: "session-b".into(),
                    lease_expires_at: now + Duration::seconds(10),
                })
                .await,
            Err(CatalogError::NotFound)
        ));

        // MemoryCatalog is a resettable unit-test double. Redis fixture
        // namespaces use a one-shot reservation and require a new namespace
        // after a partial or completed seed; this replacement models an
        // explicit in-process test fixture reset only.
        let mut restored = fixture.clone();
        restored.devices[0].active = true;
        restored.credentials[0].active = true;
        restored.credentials[0].revoked_at = None;
        catalog.seed_fixture(&restored).await.unwrap();
        let replacement = catalog
            .claim_owner(&OwnerClaimRequest {
                deployment_incarnation: "replacement-after-restore".into(),
                tenant_id: tenant,
                device_id: device,
                node_id: "node-b".into(),
                boot_id: "boot-b".into(),
                session_id: "session-b".into(),
                lease_expires_at: now + Duration::seconds(10),
            })
            .await
            .unwrap();
        assert!(replacement.token.epoch > claim.token.epoch);
    }

    #[tokio::test]
    async fn memory_catalog_reads_all_signed_membership_records() {
        let catalog = MemoryCatalog::new();
        let records = (0..3)
            .map(|index| SignedMembershipRecord {
                version: index + 1,
                bytes: format!(r#"{{"node_id":"relay-{index}"}}"#).into_bytes(),
            })
            .collect::<Vec<_>>();
        catalog
            .set_signed_memberships(records.clone())
            .await
            .expect("bounded membership directory");
        assert_eq!(catalog.read_signed_memberships().await.unwrap(), records);
        assert_eq!(
            catalog.read_signed_membership().await.unwrap(),
            records.first().cloned()
        );
        assert!(matches!(
            catalog
                .set_signed_memberships(
                    (0..=MAX_SIGNED_MEMBERSHIP_RECORDS)
                        .map(|index| SignedMembershipRecord {
                            version: index as u64 + 1,
                            bytes: vec![1],
                        })
                        .collect(),
                )
                .await,
            Err(CatalogError::InvalidInput("signed membership count"))
        ));
    }

    /// E1-33 parity with the Redis catalog: the graceful-departure marker.
    #[tokio::test]
    async fn memory_relay_departure_matches_the_redis_contract() {
        let catalog = MemoryCatalog::default();
        let boot = |boot: &str| RelayBeacon {
            deployment_incarnation: "inc".into(),
            node_id: "node-d".into(),
            boot_id: boot.into(),
        };
        let ttl = std::time::Duration::from_secs(2);
        let presence = |beacon: Option<&str>, departed: Option<&str>| crate::RelayPresence {
            beacon: beacon.map(str::to_owned),
            departed: departed.map(str::to_owned),
        };
        assert_eq!(
            catalog.read_relay_presence("inc", "node-d").await.unwrap(),
            presence(None, None),
            "control: nothing before the first write"
        );
        catalog
            .refresh_relay_beacon(&boot("boot-1"), ttl)
            .await
            .unwrap();
        assert_eq!(
            catalog.read_relay_presence("inc", "node-d").await.unwrap(),
            presence(Some("boot-1"), None)
        );
        // Departure: the marker is written and this boot's beacon deleted
        // in one step.
        catalog
            .publish_relay_departure(&boot("boot-1"), ttl)
            .await
            .unwrap();
        assert_eq!(
            catalog.read_relay_presence("inc", "node-d").await.unwrap(),
            presence(None, Some("boot-1"))
        );
        assert_eq!(
            catalog.read_relay_presence("inc", "node-e").await.unwrap(),
            presence(None, None),
            "the marker is scoped to its node"
        );
        // A late refresh by the departed boot cannot resurrect its beacon.
        assert!(matches!(
            catalog.refresh_relay_beacon(&boot("boot-1"), ttl).await,
            Err(crate::CatalogError::Conflict(crate::RELAY_DEPARTED))
        ));
        assert_eq!(
            catalog.read_relay_presence("inc", "node-d").await.unwrap(),
            presence(None, Some("boot-1"))
        );
        // A restart (another boot) clears the marker as it writes its beacon.
        catalog
            .refresh_relay_beacon(&boot("boot-2"), ttl)
            .await
            .unwrap();
        assert_eq!(
            catalog.read_relay_presence("inc", "node-d").await.unwrap(),
            presence(Some("boot-2"), None)
        );
        // A departure by a superseded boot leaves the successor's beacon:
        // the marker is there, and the live beacon wins for every reader.
        catalog
            .publish_relay_departure(&boot("boot-1"), ttl)
            .await
            .unwrap();
        assert_eq!(
            catalog.read_relay_presence("inc", "node-d").await.unwrap(),
            presence(Some("boot-2"), Some("boot-1"))
        );
        // A starting relay deletes its node's marker, whatever boot wrote it.
        assert!(
            catalog
                .clear_relay_departure("inc", "node-d")
                .await
                .unwrap()
        );
        assert!(
            !catalog
                .clear_relay_departure("inc", "node-d")
                .await
                .unwrap()
        );
        assert_eq!(
            catalog.read_relay_presence("inc", "node-d").await.unwrap(),
            presence(Some("boot-2"), None)
        );
        // The marker is never permanent: it lapses by its lifetime alone.
        catalog
            .publish_relay_departure(&boot("boot-2"), crate::MIN_RELAY_BEACON_TTL)
            .await
            .unwrap();
        tokio::time::sleep(crate::MIN_RELAY_BEACON_TTL + std::time::Duration::from_millis(150))
            .await;
        assert_eq!(
            catalog.read_relay_presence("inc", "node-d").await.unwrap(),
            presence(None, None)
        );
        // A lifetime outside the beacon bounds is refused.
        assert!(
            catalog
                .publish_relay_departure(
                    &boot("boot-2"),
                    crate::MAX_RELAY_BEACON_TTL + std::time::Duration::from_millis(1)
                )
                .await
                .is_err()
        );
    }

    /// M6-C40 parity with the Redis catalog (`m6c40_*` in
    /// `tests/redis_cluster.rs`): who may reclaim, what a fenced boot is
    /// refused, and that a fenced boot's refresh never retakes the fence.
    #[tokio::test]
    async fn memory_node_fence_matches_the_redis_contract() {
        let records = fixture();
        let catalog = MemoryCatalog::new();
        catalog.seed_fixture(&records).await.unwrap();
        let device = &records.devices[0];
        let boot = |node: &str, boot: &str| RelayBeacon {
            deployment_incarnation: "inc-1".into(),
            node_id: node.into(),
            boot_id: boot.into(),
        };
        let claim = |node: &str, boot: &str, session: &str| OwnerClaimRequest {
            deployment_incarnation: "inc-1".into(),
            tenant_id: device.tenant_id,
            device_id: device.device_id,
            node_id: node.into(),
            boot_id: boot.into(),
            session_id: session.into(),
            lease_expires_at: Utc::now() + Duration::seconds(10),
        };
        let ttl = std::time::Duration::from_secs(60);
        let fenced = |error: &CatalogError| error.is_node_fenced();

        let first = catalog
            .claim_owner(&claim("node-a", "boot-1", "s1"))
            .await
            .unwrap();
        // No fence: a later boot waits.
        assert!(matches!(
            catalog.claim_owner(&claim("node-a", "boot-2", "s2")).await,
            Err(CatalogError::OwnerBusy)
        ));
        // Another node holding its own fence: never.
        catalog
            .establish_node_fence(&boot("node-b", "boot-9"), ttl)
            .await
            .unwrap();
        assert!(matches!(
            catalog.claim_owner(&claim("node-b", "boot-9", "s3")).await,
            Err(CatalogError::OwnerBusy)
        ));
        // The record's own boot under another session: busy.
        catalog
            .establish_node_fence(&boot("node-a", "boot-1"), ttl)
            .await
            .unwrap();
        assert!(matches!(
            catalog.claim_owner(&claim("node-a", "boot-1", "s4")).await,
            Err(CatalogError::OwnerBusy)
        ));
        // The fence holder reclaims; the fenced boot writes nothing.
        catalog
            .establish_node_fence(&boot("node-a", "boot-2"), ttl)
            .await
            .unwrap();
        assert!(fenced(
            &catalog
                .renew_owner(&first.token, Utc::now() + Duration::seconds(10))
                .await
                .unwrap_err()
        ));
        assert!(fenced(
            &catalog.release_owner(&first.token).await.unwrap_err()
        ));
        assert!(fenced(
            &catalog
                .claim_owner(&claim("node-a", "boot-1", "s5"))
                .await
                .unwrap_err()
        ));
        assert_eq!(
            catalog
                .refresh_node_fence(&boot("node-a", "boot-1"), ttl)
                .await
                .unwrap(),
            NodeFenceState::Fenced
        );
        let beacon_ttl = std::time::Duration::from_secs(15);
        assert!(fenced(
            &catalog
                .refresh_relay_beacon(&boot("node-a", "boot-1"), beacon_ttl)
                .await
                .unwrap_err()
        ));
        assert!(fenced(
            &catalog
                .publish_relay_departure(&boot("node-a", "boot-1"), beacon_ttl)
                .await
                .unwrap_err()
        ));
        catalog
            .refresh_relay_beacon(&boot("node-a", "boot-2"), beacon_ttl)
            .await
            .unwrap();
        // Read and compare-and-delete, as in Redis.
        assert_eq!(
            catalog
                .read_node_fence(&boot("node-a", "boot-1"))
                .await
                .unwrap(),
            NodeFenceState::Fenced
        );
        assert_eq!(
            catalog
                .read_node_fence(&boot("node-a", "boot-2"))
                .await
                .unwrap(),
            NodeFenceState::Held
        );
        assert!(
            !catalog
                .clear_node_fence(&boot("node-a", "boot-1"))
                .await
                .unwrap()
        );
        assert_eq!(
            catalog
                .refresh_node_fence(&boot("node-a", "boot-1"), ttl)
                .await
                .unwrap(),
            NodeFenceState::Fenced
        );
        let reclaimed = catalog
            .claim_owner(&claim("node-a", "boot-2", "s6"))
            .await
            .unwrap();
        assert_eq!(reclaimed.token.epoch, first.token.epoch + 1);
        assert!(fenced(
            &catalog
                .renew_owner(&first.token, Utc::now() + Duration::seconds(10))
                .await
                .unwrap_err()
        ));
        assert_eq!(
            catalog
                .current_owner(device.tenant_id, device.device_id, Utc::now())
                .await
                .unwrap()
                .map(|claim| claim.token),
            Some(reclaimed.token.clone())
        );
        assert_eq!(
            catalog
                .refresh_node_fence(&boot("node-a", "boot-2"), ttl)
                .await
                .unwrap(),
            NodeFenceState::Held
        );
        // A lapsed fence refuses nothing and is restored by a refresh.
        catalog
            .establish_node_fence(&boot("node-a", "boot-3"), MIN_NODE_FENCE_TTL)
            .await
            .unwrap();
        tokio::time::sleep(MIN_NODE_FENCE_TTL + std::time::Duration::from_millis(100)).await;
        assert!(
            catalog
                .renew_owner(&reclaimed.token, Utc::now() + Duration::seconds(10))
                .await
                .unwrap()
        );
        assert_eq!(
            catalog
                .refresh_node_fence(&boot("node-a", "boot-2"), ttl)
                .await
                .unwrap(),
            NodeFenceState::Held
        );
        assert_eq!(
            catalog
                .refresh_node_fence(&boot("node-a", "boot-3"), ttl)
                .await
                .unwrap(),
            NodeFenceState::Fenced
        );
    }

    /// E1-14 parity with the Redis catalog: write, refresh, successor
    /// overwrite, exact-boot clear, incarnation scoping and lapse.
    #[tokio::test]
    async fn memory_relay_beacon_matches_the_redis_contract() {
        let catalog = MemoryCatalog::new();
        let beacon = |incarnation: &str, boot: &str| RelayBeacon {
            deployment_incarnation: incarnation.into(),
            node_id: "node-a".into(),
            boot_id: boot.into(),
        };
        let ttl = std::time::Duration::from_secs(30);
        assert_eq!(
            catalog.read_relay_beacon("inc", "node-a").await.unwrap(),
            None
        );
        catalog
            .refresh_relay_beacon(&beacon("inc", "boot-1"), ttl)
            .await
            .unwrap();
        assert_eq!(
            catalog
                .read_relay_beacon("inc", "node-a")
                .await
                .unwrap()
                .as_deref(),
            Some("boot-1")
        );
        // Scoped by incarnation and by node.
        assert_eq!(
            catalog.read_relay_beacon("other", "node-a").await.unwrap(),
            None
        );
        assert_eq!(
            catalog.read_relay_beacon("inc", "node-b").await.unwrap(),
            None
        );
        // A successor overwrites; the predecessor cannot delete it.
        catalog
            .refresh_relay_beacon(&beacon("inc", "boot-2"), ttl)
            .await
            .unwrap();
        assert!(
            !catalog
                .clear_relay_beacon(&beacon("inc", "boot-1"))
                .await
                .unwrap()
        );
        assert_eq!(
            catalog
                .read_relay_beacon("inc", "node-a")
                .await
                .unwrap()
                .as_deref(),
            Some("boot-2")
        );
        assert!(
            catalog
                .clear_relay_beacon(&beacon("inc", "boot-2"))
                .await
                .unwrap()
        );
        assert_eq!(
            catalog.read_relay_beacon("inc", "node-a").await.unwrap(),
            None
        );
        // Lapse by lifetime alone.
        catalog
            .refresh_relay_beacon(&beacon("inc", "boot-1"), MIN_RELAY_BEACON_TTL)
            .await
            .unwrap();
        tokio::time::sleep(MIN_RELAY_BEACON_TTL + std::time::Duration::from_millis(100)).await;
        assert_eq!(
            catalog.read_relay_beacon("inc", "node-a").await.unwrap(),
            None
        );
        // Lifetime bounds.
        for refused in [
            MIN_RELAY_BEACON_TTL - std::time::Duration::from_millis(1),
            MAX_RELAY_BEACON_TTL + std::time::Duration::from_millis(1),
        ] {
            assert!(matches!(
                catalog
                    .refresh_relay_beacon(&beacon("inc", "boot-1"), refused)
                    .await,
                Err(CatalogError::InvalidInput(_))
            ));
        }
    }

    /// The memory catalog's read, set-if-absent refresh and compare-and-
    /// delete match the Redis scripts (task row M6-C40; the Redis side is
    /// `m6c40_an_absent_fence_has_exactly_one_taker_and_only_its_holder_deletes_it`).
    #[tokio::test]
    async fn memory_node_fence_release_and_take_match_the_redis_contract() {
        let catalog = MemoryCatalog::new();
        let ttl = std::time::Duration::from_secs(60);
        let boot = |boot: &str| RelayBeacon {
            deployment_incarnation: "inc-1".into(),
            node_id: "node-a".into(),
            boot_id: boot.into(),
        };
        assert_eq!(
            catalog.read_node_fence(&boot("boot-1")).await.unwrap(),
            NodeFenceState::Held
        );
        assert!(!catalog.clear_node_fence(&boot("boot-1")).await.unwrap());
        // The read wrote nothing: another boot still takes the absent fence.
        assert_eq!(
            catalog
                .refresh_node_fence(&boot("boot-2"), ttl)
                .await
                .unwrap(),
            NodeFenceState::Held
        );
        assert_eq!(
            catalog
                .refresh_node_fence(&boot("boot-1"), ttl)
                .await
                .unwrap(),
            NodeFenceState::Fenced
        );
        assert_eq!(
            catalog.read_node_fence(&boot("boot-1")).await.unwrap(),
            NodeFenceState::Fenced
        );
        assert!(!catalog.clear_node_fence(&boot("boot-1")).await.unwrap());
        assert!(catalog.clear_node_fence(&boot("boot-2")).await.unwrap());
        assert!(!catalog.clear_node_fence(&boot("boot-2")).await.unwrap());
        assert_eq!(
            catalog
                .refresh_node_fence(&boot("boot-1"), ttl)
                .await
                .unwrap(),
            NodeFenceState::Held
        );
        assert_eq!(
            catalog.read_node_fence(&boot("boot-2")).await.unwrap(),
            NodeFenceState::Fenced
        );
    }
}
