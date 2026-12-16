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
