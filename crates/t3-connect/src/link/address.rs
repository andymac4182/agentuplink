//! Translate the account's endpoint decision into catalog operations. Moving
//! or ending an existing device is always deferred until the account wins.

use super::{ApiError, App, LoopbackOrigin, PublicAddress};
use crate::records::{Allocation, Endpoint};
use tunnel_catalog::AddressAccess;
use tunnel_public::{
    store::Batch,
    tenant::{Reserved, Wanted},
};
use uuid::Uuid;

pub(super) enum AddressChange {
    Create(PublicAddress),
    Move(PublicAddress, LoopbackOrigin),
    End(Option<Uuid>),
}

impl AddressChange {
    pub(super) async fn plan(
        app: &App,
        user: &str,
        endpoint: &mut Endpoint,
        origin: Option<LoopbackOrigin>,
        batch: &mut Batch,
    ) -> Result<Self, ApiError> {
        let found = app.device_for(user, &endpoint.name).await?;
        let Some(origin) = origin else {
            endpoint.forget(batch);
            return Ok(Self::End(found.map(|a| a.device_id)));
        };
        // The old link may have been removed while its address is still
        // present. Only retire that exact device after claiming the name.
        // Never call reserve with an unconstrained device: it can move an
        // existing origin, including one belonging to a later generation.
        let (device, retire) = match endpoint
            .allocate(&app.store, batch, found, app.settings.key_generation)
            .await?
        {
            Allocation::Existing(address) => {
                endpoint.assign(batch, Some(address.device_id))?;
                return Ok(Self::Move(address, origin));
            }
            Allocation::Fresh { device, retire } => (device, retire),
        };
        if let Some(old) = retire {
            app.end(old).await?;
        }
        let wanted = Wanted {
            name: &endpoint.name,
            account: user,
            origin,
            access: AddressAccess::Service,
            hold: "",
            device: Some(device),
        };
        match wanted
            .insert(
                app.tunnels.catalog(),
                app.id,
                app.settings.key_generation,
                app.settings.max_tunnels_per_user,
            )
            .await?
        {
            Reserved::Address(address) => {
                endpoint.assign(batch, Some(device))?;
                Ok(Self::Create(address))
            }
            Reserved::Limit => {
                endpoint.cancel(&app.store).await?;
                Err(ApiError::LinkLimit {
                    max_tunnels: app.settings.max_tunnels_per_user,
                })
            }
            Reserved::Taken => {
                endpoint.cancel(&app.store).await?;
                Err(ApiError::Store)
            }
        }
    }

    /// Only roll back a known failed comparison. A lost Redis reply can
    /// mean the account already published this device.
    pub(super) async fn discard(&self, app: &App, endpoint: &Endpoint) -> Result<(), ApiError> {
        if let Self::Create(address) = self {
            app.end(address.device_id).await?;
            endpoint.cancel(&app.store).await?;
        }
        Ok(())
    }

    pub(super) async fn apply(self, app: &App) -> Result<Option<PublicAddress>, ApiError> {
        match self {
            Self::Create(address) => Ok(Some(address)),
            Self::Move(mut address, origin) => {
                if !app.move_to(&mut address, origin).await? {
                    return Err(ApiError::Store);
                }
                Ok(Some(address))
            }
            Self::End(device) => {
                if let Some(device) = device {
                    app.end(device).await?;
                }
                Ok(None)
            }
        }
    }
}

impl App {
    pub(super) async fn observe(
        &self,
        user: &str,
        environment: &str,
    ) -> Result<Endpoint, ApiError> {
        let name = self.endpoint_key(user, environment);
        Ok(self.store.endpoint(user, environment, name).await?)
    }

    /// A name collision must never revoke or move another account's device.
    pub(super) async fn device_for(
        &self,
        user: &str,
        name: &str,
    ) -> Result<Option<PublicAddress>, ApiError> {
        let found = self.named_address(name).await?;
        if found.as_ref().is_some_and(|a| a.account != user) {
            return Err(ApiError::Internal);
        }
        Ok(found)
    }
}
