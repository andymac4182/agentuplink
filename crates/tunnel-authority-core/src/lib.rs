//! Values shared by catalog operations and private cluster messages.
//! All issuer, grant, lease and membership checks stay with their verifiers.
#![forbid(unsafe_code)]

pub mod clock;
pub mod recovery;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use uuid::Uuid;

/// Tenant boundary for principals, devices and grants.
pub type TenantId = Uuid;
/// Durable principal within a tenant.
pub type UserId = Uuid;
/// Device identifier scoped by the tenant.
pub type DeviceId = Uuid;
/// Exported service identifier within a device.
pub type ServiceId = Uuid;

/// Caller-auth policy route carried across a private owner hop so the owner
/// can recheck the exact ingress route policy without receiving credentials.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerRoute {
    Discovery,
    Unary,
    Streaming,
    WebSocketUpgrade,
    Files,
    HttpForward,
    ExitGroup,
    /// Verified context received inside a private owner-forwarding envelope.
    PeerForwarded,
}

/// The class of principal a caller verifier proved.  These classes remain
/// distinct through admission and private peer forwarding; a service or
/// staff identity never becomes a user merely because its subject string
/// happens to match one.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum CallerKind {
    User,
    Service,
    Staff,
    Device,
}

/// Immutable identity in the namespace of the verifier that proved it.
#[derive(Clone, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CallerPrincipal {
    pub kind: CallerKind,
    pub issuer_namespace: String,
    pub subject: String,
}

impl std::fmt::Debug for CallerPrincipal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CallerPrincipal")
            .field("kind", &self.kind)
            .field("issuer_namespace", &"<redacted>")
            .field("subject", &"<redacted>")
            .finish()
    }
}

impl CallerPrincipal {
    /// Make a provider-qualified identity after a verifier has checked it.
    pub fn new(
        kind: CallerKind,
        issuer_namespace: impl Into<String>,
        subject: impl Into<String>,
    ) -> Result<Self, CallerContextError> {
        let principal = Self {
            kind,
            issuer_namespace: issuer_namespace.into(),
            subject: subject.into(),
        };
        principal.validate()?;
        Ok(principal)
    }

    /// Check identifiers received over a private peer link or from an
    /// embedding adapter.  Bounds match the catalog's external identity
    /// limits; control characters are never accepted.
    pub fn validate(&self) -> Result<(), CallerContextError> {
        if !valid_caller_component(&self.issuer_namespace, 2048)
            || !valid_caller_component(&self.subject, 1024)
        {
            return Err(CallerContextError::InvalidIdentity);
        }
        Ok(())
    }
}

/// Verified identity and effective permissions returned by one configured
/// caller verifier.  `actor` records who called; `delegated_user`, when
/// present, records a separately verified user on whose behalf the actor
/// called. `expires_at` is the earliest applicable verifier-side deadline.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedCaller {
    pub actor: CallerPrincipal,
    pub delegated_user: Option<CallerPrincipal>,
    pub effective_permissions: BTreeSet<String>,
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for VerifiedCaller {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerifiedCaller")
            .field("actor", &self.actor.kind)
            .field(
                "delegated_user",
                &self.delegated_user.as_ref().map(|user| user.kind),
            )
            .field("permission_count", &self.effective_permissions.len())
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl VerifiedCaller {
    /// Construct a verified result for a provider adapter.
    pub fn new(
        actor: CallerPrincipal,
        delegated_user: Option<CallerPrincipal>,
        effective_permissions: BTreeSet<String>,
        expires_at: DateTime<Utc>,
    ) -> Result<Self, CallerContextError> {
        let caller = Self {
            actor,
            delegated_user,
            effective_permissions,
            expires_at,
        };
        caller.validate()?;
        Ok(caller)
    }

    /// Validate bounded provider output before catalog use or peer forwarding.
    pub fn validate(&self) -> Result<(), CallerContextError> {
        self.actor.validate()?;
        if let Some(user) = &self.delegated_user {
            user.validate()?;
            if user.kind != CallerKind::User
                || !matches!(self.actor.kind, CallerKind::Service | CallerKind::Staff)
            {
                return Err(CallerContextError::InvalidDelegatedUser);
            }
        }
        if self.effective_permissions.len() > MAX_CALLER_PERMISSIONS
            || self
                .effective_permissions
                .iter()
                .any(|permission| !valid_caller_component(permission, MAX_CALLER_PERMISSION_BYTES))
        {
            return Err(CallerContextError::InvalidPermissions);
        }
        Ok(())
    }

    /// Whether the provider result is still live at the given wall-clock
    /// instant.  Callers recheck after every async catalog boundary.
    #[must_use]
    pub fn is_live_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at > now
    }

    /// Identity used for catalog lookup. A separately verified delegated
    /// user is authoritative when present; otherwise User, Service and Staff
    /// actors resolve in their own provider namespace. Device identities do
    /// not resolve as consumer principals.
    #[must_use]
    pub fn catalog_principal(&self) -> Option<&CallerPrincipal> {
        if let Some(user) = &self.delegated_user {
            return Some(user);
        }
        matches!(
            self.actor.kind,
            CallerKind::User | CallerKind::Service | CallerKind::Staff
        )
        .then_some(&self.actor)
    }

    /// Stable admission key for bounded waiting before tenant resolution.
    #[must_use]
    pub fn admission_key(&self) -> [u8; 16] {
        self.identity_key(self.delegated_user.as_ref())
    }

    /// Correlate an actor across requests made for different users. This
    /// identifier is for audit only and cannot establish authorization.
    #[must_use]
    pub fn actor_key(&self) -> [u8; 16] {
        self.identity_key(None)
    }

    fn identity_key(&self, delegated: Option<&CallerPrincipal>) -> [u8; 16] {
        let mut hash = sha2::Sha256::new();
        use sha2::Digest as _;
        hash.update([self.actor.kind as u8]);
        for part in [&self.actor.issuer_namespace, &self.actor.subject] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        if let Some(user) = delegated {
            hash.update([1, user.kind as u8]);
            for part in [&user.issuer_namespace, &user.subject] {
                hash.update((part.len() as u64).to_be_bytes());
                hash.update(part.as_bytes());
            }
        } else {
            hash.update([0]);
        }
        let digest: [u8; 32] = hash.finalize().into();
        let mut key = [0; 16];
        key.copy_from_slice(&digest[..16]);
        key
    }
}

/// Client certificate facts that a transport adapter already verified.
/// An absent value means the request did not arrive with authenticated client
/// TLS. This is metadata for a verifier, never an identity by itself.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedTransportIdentity {
    pub spki_sha256: [u8; 32],
    pub certificate_not_before: DateTime<Utc>,
    pub certificate_expires_at: DateTime<Utc>,
}

/// Invalid provider output or malformed verified context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerContextError {
    InvalidIdentity,
    InvalidDelegatedUser,
    InvalidPermissions,
}

impl std::fmt::Display for CallerContextError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidIdentity => "invalid caller identity",
            Self::InvalidDelegatedUser => "invalid delegated user",
            Self::InvalidPermissions => "invalid caller permissions",
        })
    }
}

impl std::error::Error for CallerContextError {}

/// Hard bounds on verified permissions carried in memory or an owner envelope.
pub const MAX_CALLER_PERMISSIONS: usize = 32;
pub const MAX_CALLER_PERMISSION_BYTES: usize = 64;
pub const MAX_CALLER_ISSUER_NAMESPACES: usize = 16;

fn valid_caller_component(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

/// Identity produced only after a consumer credential has passed issuer,
/// subject, audience, lifetime, and scope validation and has been mapped to a
/// durable membership.  There is intentionally no tenant claim here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatedConsumer {
    pub tenant_id: TenantId,
    pub principal_id: UserId,
}

/// The full fencing identity of a live device owner.  A partial token cannot
/// renew or release a lease.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerToken {
    pub deployment_incarnation: String,
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub node_id: String,
    pub boot_id: String,
    pub session_id: String,
    pub epoch: u64,
}

/// Consumer and time bounds after the issuer and catalog have admitted a token.
/// The serialized bearer stays separate from this value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedAccessToken {
    pub consumer: AuthenticatedConsumer,
    pub issuer: String,
    pub subject: String,
    pub scopes: BTreeSet<String>,
    pub expires_at: DateTime<Utc>,
}
