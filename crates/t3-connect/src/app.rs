//! What a request to T3 Connect's contract needs on top of its tenant.

use std::{ops::Deref, sync::Arc};

use tunnel_catalog::PublicAddress;
use tunnel_public::{Tenant, jwt::SigningKey};

use crate::{
    contract::{error::ApiError, wire::ManagedEndpoint},
    records::{Environment, Records, TunnelOwner},
    sealed_push::Gateway,
};

pub(crate) struct App {
    tenant: Arc<Tenant>,
    /// Signs what environments and clients check.
    pub(crate) mint: SigningKey,
    pub(crate) store: Records,
    pub(crate) web_app_url: Option<String>,
    pub(crate) sealed_push: Option<Arc<Gateway>>,
}

impl Deref for App {
    type Target = Arc<Tenant>;

    fn deref(&self) -> &Arc<Tenant> {
        &self.tenant
    }
}

/// The key that this contract's tokens are signed with.
pub(crate) fn mint_key(tenant: &Tenant) -> Result<SigningKey, ApiError> {
    tenant
        .keys
        .signing_key("t3-connect-mint")
        .map_err(|_| ApiError::Internal)
}

impl App {
    pub(crate) fn new(
        tenant: &Arc<Tenant>,
        web_app_url: Option<String>,
        sealed_push: Option<Arc<Gateway>>,
    ) -> Result<Self, ApiError> {
        Ok(Self {
            mint: mint_key(tenant)?,
            store: Records(tenant.store.clone()),
            tenant: tenant.clone(),
            web_app_url,
            sealed_push,
        })
    }

    /// 16 hex characters that name an environment's address.
    pub(crate) fn endpoint_key(&self, user_id: &str, environment_id: &str) -> String {
        let name = format!("{}:{user_id}{environment_id}", user_id.len());
        self.keys.derive("t3-connect-endpoint", &name)[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub(crate) fn endpoint(&self, endpoint_key: &str) -> Result<ManagedEndpoint, ApiError> {
        ManagedEndpoint::for_hostname(&self.public_host(endpoint_key)).ok_or(ApiError::Internal)
    }

    /// The environment whose traffic an address carries, or would if its host
    /// were not shut down.  A user taken off the operator's list has none.
    pub(crate) async fn environment_at(
        &self,
        endpoint_key: &str,
    ) -> Result<Option<(TunnelOwner, Environment)>, ApiError> {
        let Some((owner, environment)) = self.store.environment_at(endpoint_key).await? else {
            return Ok(None);
        };
        let is_its_own = self.endpoint_key(&owner.user_id, &owner.environment_id) == endpoint_key;
        let served = is_its_own && self.identity.is_allowed(&owner.user_id).await?;
        Ok(served.then_some((owner, environment)))
    }

    /// End the address of this name with its device.
    pub(crate) async fn end_named(&self, endpoint_key: &str) -> Result<(), ApiError> {
        if let Some(address) = self.named_address(endpoint_key).await? {
            self.end(address.device_id).await?;
        }
        Ok(())
    }

    /// Capture the exact device that currently owns this name.
    pub(crate) async fn named_address(
        &self,
        endpoint_key: &str,
    ) -> Result<Option<PublicAddress>, ApiError> {
        self.tunnels
            .catalog()
            .public_address_named(self.id, endpoint_key)
            .await
            .map_err(tunnel_public::identity::AccessError::from)
            .map_err(ApiError::from)
    }
}
