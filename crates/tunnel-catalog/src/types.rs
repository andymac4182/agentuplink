use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use uuid::Uuid;

pub use tunnel_authority_core::{DeviceId, ServiceId, TenantId, UserId};

pub type CredentialId = Uuid;
pub type GrantRevision = u64;

/// The maximum encoded size of one opaque signed membership record.  The
/// record is intentionally kept as bytes here; signature parsing and
/// verification belong to the cluster trust boundary.
pub const MAX_SIGNED_MEMBERSHIP_BYTES: usize = 16 * 1024;
/// The maximum number of signed relay records in the Redis membership
/// directory.  This mirrors the cluster verifier's node bound while keeping
/// the catalog crate independent of the cluster trust crate.
pub const MAX_SIGNED_MEMBERSHIP_RECORDS: usize = 32;

/// One device cannot have an unbounded set of outstanding attachment tickets.
/// Redis enforces this cap atomically with ticket creation.
pub const MAX_ATTACHMENT_TICKETS_PER_DEVICE: usize = 64;

pub type AttachmentPurpose = String;

pub use tunnel_authority_core::AuthenticatedConsumer;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalIdentity {
    pub issuer: String,
    pub subject: String,
    pub user_id: UserId,
}

pub(crate) fn valid_principal_identity(issuer: &str, subject: &str) -> bool {
    valid_opaque_identity_component(issuer, 2048) && valid_opaque_identity_component(subject, 1024)
}

fn valid_opaque_identity_component(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= max_bytes
        && !value.chars().any(|character| character.is_control())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRecord {
    pub tenant_id: TenantId,
    pub display_name: String,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    pub user_id: UserId,
    pub display_name: String,
}

/// Roles are catalog facts.  Authorization for a service still requires an
/// explicit grant; a membership role never becomes a service permission by
/// itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipRole {
    #[default]
    Member,
    Admin,
}

impl MembershipRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Admin => "admin",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipRecord {
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub role: MembershipRole,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialRecord {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub credential_id: CredentialId,
    /// Lower-case SHA-256 hex of the certificate public-key SPKI.  Private
    /// keys and certificate bodies are never part of this record.
    pub spki_fingerprint: String,
    pub serial: Option<String>,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub active: bool,
}

/// What became of a key a device joined with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceKeyReplacement {
    /// It is the key the device has.
    Unchanged,
    /// It is the device's only usable key now.
    Replaced,
    /// It was the device's and is revoked or has expired.  Nothing changed.
    Superseded,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub owner_user_id: UserId,
    pub credential_id: CredentialId,
    pub spki_fingerprint: String,
    pub credential_not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub credential_revoked_at: Option<DateTime<Utc>>,
    pub device_active: bool,
    pub credential_active: bool,
    pub device_version: GrantRevision,
    pub owner_epoch: u64,
    pub last_seen_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ServiceRecord {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub service_id: ServiceId,
    pub service_type: String,
    pub display_name: String,
    pub capabilities: serde_json::Value,
    pub version: GrantRevision,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ServiceSpec {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub service_id: ServiceId,
    pub service_type: String,
    pub display_name: String,
    #[serde(default)]
    pub capabilities: serde_json::Value,
    #[serde(default = "default_revision")]
    pub version: GrantRevision,
    #[serde(default = "default_active")]
    pub active: bool,
}

/// Grant operations are opaque capability names at this layer.  Concrete
/// adapters define names such as `echo:invoke`, `fs:read`, or `fs:write`,
/// while the catalog preserves the set without granting anything implicitly.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionSet {
    #[serde(default)]
    pub operations: BTreeSet<String>,
}

impl PermissionSet {
    pub fn allows(&self, operation: &str) -> bool {
        self.operations.contains(operation)
    }
}

pub type GrantConstraints = serde_json::Value;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GrantSpec {
    pub tenant_id: TenantId,
    pub principal_id: UserId,
    pub device_id: DeviceId,
    pub service_id: ServiceId,
    pub permissions: PermissionSet,
    #[serde(default = "default_constraints")]
    pub constraints: GrantConstraints,
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default = "default_active")]
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GrantSnapshot {
    pub tenant_id: TenantId,
    pub principal_id: UserId,
    pub device_id: DeviceId,
    pub service_id: ServiceId,
    pub revision: GrantRevision,
    pub permissions: PermissionSet,
    pub constraints: GrantConstraints,
    /// The authoritative wall-clock expiry.  Relay actors convert this to a
    /// monotonic deadline anchored at `read_started_at`.
    pub valid_until: DateTime<Utc>,
    pub read_started_at: DateTime<Utc>,
}

impl GrantSnapshot {
    /// Check scope, operation and deadline before inspecting presence.
    #[must_use]
    pub fn permits(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: DeviceId,
        service_id: ServiceId,
        operation: &str,
        at: DateTime<Utc>,
    ) -> bool {
        self.tenant_id == principal.tenant_id
            && self.principal_id == principal.principal_id
            && self.device_id == device_id
            && self.service_id == service_id
            && self.permissions.allows(operation)
            && self.valid_until > at
    }
}

/// Authority records for one challenge on an already identified tunnel.
/// The relay must still compare the frozen scope, owner token, device version,
/// credential and every deadline before sending a confirmation.
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceChallengeSnapshot {
    pub grant: GrantSnapshot,
    pub owner: Option<OwnerClaim>,
    pub identity: Option<DeviceIdentity>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceListFilter {
    pub service_id: Option<ServiceId>,
    pub owner_user_id: Option<UserId>,
    /// Inactive devices remain hidden by default.  Offline is a presence state
    /// and is still listed when the durable device is active.
    pub include_inactive: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub owner_user_id: UserId,
    pub display_name: String,
    pub active: bool,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub services: Vec<ServiceRecord>,
    pub grant_revision: GrantRevision,
}

impl DeviceSummary {
    pub(crate) fn lists_service(
        &self,
        tenant: TenantId,
        device: DeviceId,
        service: ServiceId,
    ) -> bool {
        self.active
            && self.tenant_id == tenant
            && self.device_id == device
            && self.services.iter().any(|s| {
                s.active
                    && s.tenant_id == tenant
                    && s.device_id == device
                    && s.service_id == service
            })
    }
}

/// Optional work that can share a fresh consumer lookup. Only the exact
/// device case can return its grant. A group still requires a fresh
/// authorization after the relay reserves its chosen device.
#[derive(Clone, Copy, Debug)]
pub enum ServiceQuery<'a> {
    Device {
        device_id: DeviceId,
        service_id: ServiceId,
        operation: &'a str,
        /// Also read which relay owns the device, for a permitted request.
        owner: bool,
    },
    Group(ServiceOwnerQuery<'a>),
}

impl<'a> ServiceQuery<'a> {
    pub(crate) fn operation(self) -> &'a str {
        match self {
            Self::Device { operation, .. } => operation,
            Self::Group(group) => group.operation,
        }
    }
}

#[derive(Debug)]
pub enum ServiceRead {
    Device(Box<DeviceService>),
    Group(ServiceCandidates),
}

/// An indexed device and its grant read in the same operation as the
/// consumer. They retain the ordinary visibility and grant semantics. With a
/// live grant the device lists the requested service alone, so its
/// `services` and `grant_revision` say nothing about its other services.
#[derive(Debug)]
pub struct DeviceService {
    pub device_id: DeviceId,
    pub service_id: ServiceId,
    pub device: Option<DeviceSummary>,
    pub grant: Option<GrantSnapshot>,
    /// The device's live owner, read in the same operation when the query
    /// asked for it.  `None` without that request, and without a live grant
    /// for the query's operation: a caller that is not permitted learns
    /// nothing about presence.
    pub owner: Option<OwnerRead>,
}

/// The answer to a read of a device's owner: its live claim, or none.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnerRead(pub Option<crate::OwnerClaim>);

/// How many devices one group read checks; the relay takes no larger group.
pub const MAX_CHECKED_CANDIDATES: usize = 32;

/// A hint for combining a service listing with checks on a group.
/// Registered capabilities must match an entire entry of a list that has
/// any. A different representation then always leaves selection to the
/// ordinary per-device path. The caller judges every capability itself.
#[derive(Clone, Copy, Debug)]
pub struct ServiceOwnerQuery<'a> {
    pub service_id: ServiceId,
    /// Limit candidate discovery to the specified exit group when an
    /// authoritative index is available. Always check returned capabilities.
    pub group_id: Option<Uuid>,
    pub service_type: &'a str,
    pub operation: &'a str,
    pub capabilities: &'a [serde_json::Value],
}

/// Selection never authorizes a stream. With no batch the caller checks
/// each matching member separately. With a batch, an absent grant means
/// denied and an absent owner for a granted member means offline.
#[derive(Debug)]
pub struct ServiceCandidates {
    pub visible: Vec<DeviceSummary>,
    pub authorized:
        Option<std::collections::BTreeMap<DeviceId, (GrantSnapshot, Option<OwnerClaim>)>>,
    /// Devices in `visible` whose grant or owner could not be read. Only a
    /// query without capabilities has any: its caller judges which devices
    /// matter, and must fail if one of them is here.
    pub unreadable: std::collections::BTreeSet<DeviceId>,
}

impl ServiceCandidates {
    #[must_use]
    pub fn listed(visible: Vec<DeviceSummary>) -> Self {
        Self {
            visible,
            authorized: None,
            unreadable: std::collections::BTreeSet::new(),
        }
    }
}

pub use tunnel_authority_core::OwnerToken;

/// One relay process's liveness beacon identity (task row E1-14).
///
/// The beacon is availability evidence only: a short-lived, incarnation-scoped
/// coordination key that says "the relay process with this boot is running
/// and can reach the authority".  It is never read for authorization,
/// ownership, routing or trust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayBeacon {
    pub deployment_incarnation: String,
    pub node_id: String,
    pub boot_id: String,
}

/// Most devices in one [`crate::Catalog::device_standings`].
pub const MAX_DEVICE_STANDINGS: usize = 64;

/// A device that a relay has a session for.
#[derive(Clone, Debug)]
pub struct DeviceQuery {
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub spki_fingerprint: String,
}

/// What [`crate::Catalog::resolve_device`] and
/// [`crate::Catalog::current_owner`] say of one device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceStanding {
    pub identity: Option<DeviceIdentity>,
    pub owner: Option<OwnerClaim>,
}

/// How far a reader of [`crate::Catalog::device_changes`] has come.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceChangeMark {
    /// The Redis run that answered. Numbers of two runs say nothing of each
    /// other.
    pub redis_run: String,
    pub number: u64,
}

/// What changed since a [`DeviceChangeMark`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceChanges {
    /// How far this answer goes.
    pub mark: DeviceChangeMark,
    /// The tenant and id of each device whose record or credential changed,
    /// oldest first. `None` if it may be any.
    pub devices: Option<Vec<(Uuid, Uuid)>>,
    /// There is more after `mark` already.
    pub more: bool,
}

/// What the authority holds about one relay node's liveness, read in one
/// step (task row E1-33).
///
/// `departed` is the boot identifier a relay wrote when it stopped
/// gracefully, after it had released what it owned and before it stopped
/// its private peer listener (docs/cluster.md, "The order of a graceful
/// stop").  Like the beacon it is availability evidence only and grants
/// nothing.  A live `beacon` always wins: a marker read together with a
/// beacon says nothing about the running process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayPresence {
    pub beacon: Option<String>,
    pub departed: Option<String>,
}

/// Shortest relay-beacon lifetime a catalog accepts.
pub const MIN_RELAY_BEACON_TTL: std::time::Duration = std::time::Duration::from_secs(1);

/// Longest relay-beacon lifetime a catalog accepts.  A beacon is short-lived
/// by definition: a longer one would keep a dead relay looking alive.
pub const MAX_RELAY_BEACON_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// Shortest node-fence lifetime a catalog accepts (task row M6-C40).
pub const MIN_NODE_FENCE_TTL: std::time::Duration = std::time::Duration::from_secs(1);

/// Longest node-fence lifetime a catalog accepts.
pub const MAX_NODE_FENCE_TTL: std::time::Duration = std::time::Duration::from_secs(3600);

/// Whether a relay process still holds its node's boot fence (task row
/// M6-C40; docs/cluster.md, "Node boot fence").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeFenceState {
    /// The fence names this boot (or had lapsed and was restored to it).
    Held,
    /// The fence names another boot of the node: a newer process started.
    /// This boot may no longer write an owner record and never becomes the
    /// holder again.
    Fenced,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerClaimRequest {
    pub deployment_incarnation: String,
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub node_id: String,
    pub boot_id: String,
    pub session_id: String,
    pub lease_expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerClaim {
    pub token: OwnerToken,
    pub lease_expires_at: DateTime<Utc>,
}

/// The binding that an attachment ticket carries.  All fields are checked in
/// one Redis operation at issue and consume time; none are inferred from a
/// caller-controlled locator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentTicketBinding {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    /// Lower-case SHA-256 hex of the authenticated device certificate SPKI.
    pub spki_fingerprint: String,
    pub owner: OwnerToken,
    pub generation: u64,
    pub connection_id: String,
    pub purpose: AttachmentPurpose,
    /// Digest of the request/attachment context, supplied by the owner and
    /// compared byte-for-byte on consume.
    pub binding_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentTicketIssueRequest {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub spki_fingerprint: String,
    pub owner: OwnerToken,
    pub generation: u64,
    pub connection_id: String,
    pub purpose: AttachmentPurpose,
    pub binding_digest: String,
    pub expires_at: DateTime<Utc>,
}

impl AttachmentTicketIssueRequest {
    pub fn binding(&self) -> AttachmentTicketBinding {
        AttachmentTicketBinding {
            tenant_id: self.tenant_id,
            device_id: self.device_id,
            spki_fingerprint: self.spki_fingerprint.clone(),
            owner: self.owner.clone(),
            generation: self.generation,
            connection_id: self.connection_id.clone(),
            purpose: self.purpose.clone(),
            binding_digest: self.binding_digest.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentTicketConsumeRequest {
    /// The opaque value returned by `issue_attachment_ticket`; it is never
    /// persisted by the catalog.
    pub ticket: String,
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub spki_fingerprint: String,
    pub owner: OwnerToken,
    pub generation: u64,
    pub connection_id: String,
    pub purpose: AttachmentPurpose,
    pub binding_digest: String,
}

impl AttachmentTicketConsumeRequest {
    pub fn binding(&self) -> AttachmentTicketBinding {
        AttachmentTicketBinding {
            tenant_id: self.tenant_id,
            device_id: self.device_id,
            spki_fingerprint: self.spki_fingerprint.clone(),
            owner: self.owner.clone(),
            generation: self.generation,
            connection_id: self.connection_id.clone(),
            purpose: self.purpose.clone(),
            binding_digest: self.binding_digest.clone(),
        }
    }
}

/// A bounded routing locator.  It contains the digest only; the opaque ticket
/// itself must be presented separately to the owner for atomic consumption.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentTicketLocator {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentTicket {
    pub ticket: String,
    pub locator: AttachmentTicketLocator,
    pub expires_at: DateTime<Utc>,
}

/// The consumed binding returned after the one-use transition succeeds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumedAttachmentTicket {
    pub binding: AttachmentTicketBinding,
    pub expires_at: DateTime<Utc>,
}

/// One opaque, independently signed relay membership record.  This is a
/// single-node value; the catalog's plural read API supplies the bounded
/// deployment directory as a collection of these records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMembershipRecord {
    pub version: u64,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CatalogFixture {
    #[serde(default)]
    pub tenants: Vec<TenantRecord>,
    #[serde(default)]
    pub users: Vec<UserRecord>,
    #[serde(default)]
    pub identities: Vec<PrincipalIdentity>,
    #[serde(default)]
    pub memberships: Vec<MembershipRecord>,
    #[serde(default)]
    pub devices: Vec<FixtureDevice>,
    #[serde(default)]
    pub credentials: Vec<CredentialRecord>,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
    #[serde(default)]
    pub grants: Vec<GrantSpec>,
}

impl CatalogFixture {
    /// Apply the relationship, uniqueness, fingerprint and size rules every
    /// seed must pass before the Redis catalog writes it, without contacting
    /// Redis.  This is the same function `seed_fixture` and
    /// `RedisCatalog::provision_initial_catalog` call first, exposed so an
    /// operator dry run reports the verdict the write would reach.
    pub fn validate(&self) -> Result<(), crate::CatalogError> {
        crate::redis::validate_fixture(self)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FixtureDevice {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub owner_user_id: UserId,
    pub display_name: String,
    #[serde(default = "default_active")]
    pub active: bool,
    pub last_seen_at: Option<DateTime<Utc>>,
}

fn default_revision() -> GrantRevision {
    1
}

fn default_active() -> bool {
    true
}

fn default_constraints() -> GrantConstraints {
    serde_json::Value::Object(serde_json::Map::new())
}
