//! Trusted embedded-host control plane for an existing device. The host
//! authenticates the operator, determines all four existing identifiers and
//! has its external CA certify a fresh device key. There is no HTTP route.
//! The catalog checks the tenant, owner and predecessor atomically.

use std::sync::Weak;

use chrono::{DateTime, Utc};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{Catalog, CatalogError, RedisCatalog};
use uuid::Uuid;

use crate::catalog_changes::{CredentialPlanInput, plan_add_credential_from_pem};

/// A request from a trusted host. Only public certificate material crosses
/// this boundary. Never include the PEM or the input in diagnostics.
pub struct CredentialUpdate<'a> {
    pub tenant_id: &'a str,
    pub owner_user_id: &'a str,
    pub device_id: &'a str,
    pub previous_credential_id: &'a str,
    pub credential_id: &'a str,
    pub certificate_pem: &'a str,
    pub overlap_until: &'a str,
}

/// Facts a host can save alongside the new device registration.
pub struct CredentialReceipt {
    pub credential_id: Uuid,
    pub spki_sha256: String,
    pub expires_at: DateTime<Utc>,
    pub overlap_until: DateTime<Utc>,
}

/// No backend text or submitted bytes cross the host boundary. A lost
/// response must be reconciled against the caller's credential ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialError {
    Invalid,
    Conflict,
    Busy,
    Stopped,
    OutcomeUnknown,
    Unavailable,
}

impl CredentialError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Invalid => "INVALID_CREDENTIAL",
            Self::Conflict => "CREDENTIAL_CONFLICT",
            Self::Busy => "CREDENTIAL_BUSY",
            Self::Stopped => "RELAY_STOPPED",
            Self::Unavailable => "CREDENTIAL_UNAVAILABLE",
            Self::OutcomeUnknown => "CREDENTIAL_OUTCOME_UNKNOWN",
        }
    }
}

impl From<CatalogError> for CredentialError {
    fn from(error: CatalogError) -> Self {
        match error {
            CatalogError::WriteOutcomeUnknown(_) => Self::OutcomeUnknown,
            CatalogError::Database(_) | CatalogError::Serialization(_) => Self::Unavailable,
            CatalogError::InvalidInput(_) => Self::Invalid,
            _ => Self::Conflict,
        }
    }
}

fn id(value: &str) -> Result<Uuid, CredentialError> {
    Uuid::parse_str(value)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or(CredentialError::Invalid)
}

const MAX_OPERATIONS: u32 = 4;

/// Bound to the startup CA and catalog. A stale JS handle cannot keep the
/// database connection open after its relay goes away.
pub struct DeviceCredentials {
    catalog: Weak<RedisCatalog>,
    ca_pem: Vec<u8>,
    stopped: CancellationToken,
    operations: Semaphore,
}

impl DeviceCredentials {
    pub(crate) fn new(
        catalog: Weak<RedisCatalog>,
        ca_pem: Vec<u8>,
        stopped: CancellationToken,
    ) -> Self {
        Self {
            catalog,
            ca_pem,
            // Stop credential admission independently of the relay's ordered
            // drain. Parent cancellation still covers unexpected failures.
            stopped: stopped.child_token(),
            operations: Semaphore::new(MAX_OPERATIONS as usize),
        }
    }

    /// Close admission immediately, without cancelling the actor or aborting
    /// a catalog operation which may already have committed.
    pub fn begin_shutdown(&self) {
        self.stopped.cancel();
    }

    /// Only the owning relay waits here. No new host request queues behind
    /// the drain. Already admitted operations hold their permits through the
    /// bounded catalog reply, including an explicit unknown write outcome.
    pub(crate) async fn drain(&self) {
        self.begin_shutdown();
        let _all = self.operations.acquire_many(MAX_OPERATIONS).await;
    }

    fn ensure_running(&self) -> Result<(), CredentialError> {
        if self.stopped.is_cancelled() {
            Err(CredentialError::Stopped)
        } else {
            Ok(())
        }
    }

    fn admit(&self) -> Result<SemaphorePermit<'_>, CredentialError> {
        self.ensure_running()?;
        let permit = self
            .operations
            .try_acquire()
            .map_err(|_| CredentialError::Busy)?;
        // A stop may have raced the first check and acquired all permits.
        self.ensure_running()?;
        Ok(permit)
    }

    /// Confirm an active registration after an uncertain result. A different
    /// scope returns false. An unavailable authority always returns an error.
    pub async fn is_active(
        &self,
        tenant: &str,
        owner: &str,
        device: &str,
        credential: &str,
        certificate_pem: &[u8],
    ) -> Result<bool, CredentialError> {
        use CredentialError::{Invalid, Stopped, Unavailable};
        let _permit = self.admit()?;
        let catalog = self.catalog.upgrade().ok_or(Stopped)?;
        let (tenant, owner, device, credential) =
            (id(tenant)?, id(owner)?, id(device)?, id(credential)?);
        let cert = crate::provisioning::verified_device_credential_from_pem(
            certificate_pem,
            &self.ca_pem,
            device,
            Utc::now(),
        )
        .map_err(|_| Invalid)?;
        self.ensure_running()?;
        let active = catalog
            .resolve_device(&cert.spki_fingerprint, Utc::now())
            .await
            .map_err(|_| Unavailable)?;
        Ok(active.is_some_and(|found| {
            found.tenant_id == tenant
                && found.owner_user_id == owner
                && found.device_id == device
                && found.credential_id == credential
                && found.spki_fingerprint == cert.spki_fingerprint
        }))
    }

    /// Register the successor and shorten the old credential's lifetime in
    /// one catalog operation. Once dispatched, await the result even if the
    /// host starts shutting down. Never automatically replay the write.
    ///
    /// # Errors
    /// Invalid certificate, refused transition, no capacity, stopped relay
    /// or an uncertain backend outcome (reconcile before proceeding).
    pub async fn add(
        &self,
        update: CredentialUpdate<'_>,
    ) -> Result<CredentialReceipt, CredentialError> {
        use CredentialError::{Invalid, Stopped};
        let _permit = self.admit()?;
        let catalog = self.catalog.upgrade().ok_or(Stopped)?;
        let until = DateTime::parse_from_rfc3339(update.overlap_until).map_err(|_| Invalid)?;
        let plan = plan_add_credential_from_pem(
            CredentialPlanInput {
                tenant_id: id(update.tenant_id)?,
                device_id: id(update.device_id)?,
                owner_user_id: id(update.owner_user_id)?,
                previous_credential_id: id(update.previous_credential_id)?,
                credential_id: id(update.credential_id)?,
            },
            update.certificate_pem.as_bytes(),
            &self.ca_pem,
            until.with_timezone(&Utc),
            Utc::now(),
        )
        .map_err(|_| Invalid)?;
        self.ensure_running()?;
        catalog
            .add_credential(
                plan.owner_user_id,
                plan.previous_credential_id,
                &plan.credential,
                plan.overlap_until,
            )
            .await?;
        Ok(CredentialReceipt {
            credential_id: plan.credential.credential_id,
            spki_sha256: plan.credential.spki_fingerprint,
            expires_at: plan.credential.expires_at,
            overlap_until: plan.overlap_until,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_refuses_preflight_and_joins_already_dispatched_operations() {
        let relay = CancellationToken::new();
        let credentials = DeviceCredentials::new(Weak::new(), vec![], relay.clone());
        let mut in_flight = (0..MAX_OPERATIONS)
            .map(|_| credentials.admit().unwrap())
            .collect::<Vec<_>>();
        assert!(matches!(credentials.admit(), Err(CredentialError::Busy)));

        credentials.begin_shutdown();
        assert!(!relay.is_cancelled());
        assert!(matches!(credentials.admit(), Err(CredentialError::Stopped)));
        // A request still in certificate validation must fail its final
        // pre-dispatch check. A dispatched write must finish before drain.
        assert_eq!(credentials.ensure_running(), Err(CredentialError::Stopped));
        in_flight.truncate(1);
        let drain = credentials.drain();
        tokio::pin!(drain);
        tokio::select! {
            biased;
            () = &mut drain => panic!("drain completed while a write was in flight"),
            () = std::future::ready(()) => {}
        }
        drop(in_flight);
        drain.await;
        assert!(matches!(credentials.admit(), Err(CredentialError::Stopped)));
        assert!(!relay.is_cancelled());
    }

    #[tokio::test]
    async fn relay_failure_also_closes_credential_admission() {
        let relay = CancellationToken::new();
        let credentials = DeviceCredentials::new(Weak::new(), vec![], relay.clone());
        relay.cancel();
        assert!(matches!(credentials.admit(), Err(CredentialError::Stopped)));
        credentials.drain().await;
    }
}
