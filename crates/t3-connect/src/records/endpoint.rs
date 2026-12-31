//! The catalog and account store have different Redis key spaces. Claim a
//! fresh device before reserving its name, then publish the ID in the same
//! batch as the account. Never give the connector an unpublished device.

mod ownership;

use ownership::Binding;
use serde::{Deserialize, Serialize};
use tunnel_catalog::PublicAddress;
use uuid::Uuid;

use super::{Account, Batch, Environment, EnvironmentOwner, Loaded, Records, StoreError, encode};

#[derive(Clone, Copy, Deserialize, Serialize)]
enum Device {
    /// A later request may displace an interrupted reservation, never adopt it.
    Preparing(Uuid),
    Active(Uuid),
    /// The link keeps its name. A delayed release still owns the old device.
    Released,
}

pub(crate) struct Endpoint {
    pub link: Option<Environment>,
    pub name: String,
    account_key: String,
    account_raw: Option<String>,
    device_key: String,
    device: Loaded<Device>,
}

pub(crate) enum Allocation {
    Existing(PublicAddress),
    Fresh { device: Uuid, retire: Option<Uuid> },
}

impl Records {
    pub(super) fn endpoint_device_key(&self, name: &str) -> String {
        self.key("endpoint-device", &[name])
    }

    /// Read this before the catalog lookup. Every subsequent transition
    /// checks both documents, including when either one was absent.
    pub(crate) async fn endpoint(
        &self,
        user: &str,
        environment: &str,
        name: String,
    ) -> Result<Endpoint, StoreError> {
        let account_key = self.account_key(user);
        let device_key = self.endpoint_device_key(&name);
        let (account, device) = self
            .load_pair::<Account, Device>(
                (&account_key, "account"),
                (&device_key, "endpoint device"),
            )
            .await?;
        Ok(Endpoint {
            link: account
                .value
                .and_then(|mut a| a.environments.remove(environment)),
            name,
            account_key,
            account_raw: account.raw,
            device_key,
            device,
        })
    }

    pub(crate) async fn watch_owner(
        &self,
        digest: &str,
        batch: &mut Batch,
    ) -> Result<Option<EnvironmentOwner>, StoreError> {
        let key = self.owner_key(digest);
        let owner = self.load(&key, "environment").await?;
        batch.unchanged_raw(&key, owner.raw);
        Ok(owner.value)
    }
}

impl Endpoint {
    /// A missing device document on a managed link is the legacy format.
    /// No link, activity-only and released links never inherit a catalog ID.
    pub fn owns(&self, device: Uuid) -> bool {
        let managed = self
            .link
            .as_ref()
            .and_then(|link| link.endpoint_key.as_ref());
        let binding = match self.device.value {
            None => Binding::Legacy,
            Some(Device::Active(expected)) => Binding::Assigned(expected),
            Some(Device::Preparing(_) | Device::Released) => Binding::Unavailable,
        };
        ownership::owns(managed == Some(&self.name), binding, device)
    }

    pub fn watch(&self, batch: &mut Batch) {
        batch.unchanged_raw(&self.account_key, self.account_raw.clone());
        batch.unchanged(&self.device_key, &self.device);
    }

    pub fn forget(&self, batch: &mut Batch) {
        self.watch(batch);
        batch.delete(&self.device_key);
    }

    /// Only the request that still owns a provisional reservation may
    /// withdraw it. Never remove an active or successor assignment.
    pub async fn cancel(&self, store: &Records) -> Result<(), StoreError> {
        if matches!(self.device.value, Some(Device::Preparing(_))) {
            let mut batch = Batch::default();
            batch.unchanged(&self.device_key, &self.device);
            if self
                .link
                .as_ref()
                .and_then(|link| link.endpoint_key.as_ref())
                == Some(&self.name)
            {
                // Absence on a managed link means a pre-upgrade device can
                // be reused. A failed allocation must not restore that right.
                batch.set_owned(&self.device_key, encode(&Device::Released)?);
            } else {
                batch.delete(&self.device_key);
            }
            store.commit(batch).await?;
        }
        Ok(())
    }

    /// Decide which device to use while the account still has its old
    /// credential. A lost comparison never authorizes catalog cleanup.
    pub async fn allocate(
        &mut self,
        store: &Records,
        observed: &Batch,
        found: Option<PublicAddress>,
        generation: u32,
    ) -> Result<Allocation, StoreError> {
        let retire = match found {
            Some(address) if address.generation == generation && self.owns(address.device_id) => {
                return Ok(Allocation::Existing(address));
            }
            address => address.map(|a| a.device_id),
        };
        let id = Uuid::new_v4();
        let preparing = Device::Preparing(id);
        let raw = encode(&preparing)?;
        let mut batch = observed.clone();
        self.watch(&mut batch);
        batch.set(&self.device_key, &raw);
        if !store.commit(batch).await? {
            return Err(StoreError::Contended);
        }
        self.device = Loaded {
            value: Some(preparing),
            raw: Some(raw),
        };
        Ok(Allocation::Fresh { device: id, retire })
    }

    /// Publish or release the device in the account's compare-and-set.
    pub fn assign(&self, batch: &mut Batch, id: Option<Uuid>) -> Result<(), StoreError> {
        self.watch(batch);
        let state = id.map_or(Device::Released, Device::Active);
        batch.set_owned(&self.device_key, encode(&state)?);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
