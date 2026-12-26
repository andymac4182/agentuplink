use std::collections::BTreeMap;

use crate::contract::wire::{LinkCapabilities, ManagedEndpoint};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{ATTEMPTS, Batch, Loaded, Records, StoreError, digest, encode};

/// Everything one account has linked, by environment id.  One document, so
/// a limit on the account holds against concurrent links.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Account {
    pub environments: BTreeMap<String, Environment>,
}

/// One active link.  An unlinked environment has no record.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Environment {
    pub public_key: String,
    pub label: String,
    pub endpoint: ManagedEndpoint,
    pub notifications: bool,
    pub live_activities: bool,
    #[serde(default)]
    pub hold_webhooks: bool,
    pub linked_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// The name of its address, when this server carries the traffic.  The
    /// address itself is the relay's record.
    pub endpoint_key: Option<String>,
    /// The cloud machine that it runs on, by the machine manager's id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

impl Environment {
    /// Whether this server carries the traffic.
    pub fn is_managed(&self) -> bool {
        self.endpoint_key.is_some()
    }
}

/// An environment as its key proves it.  Anyone can claim an id, so an id
/// alone identifies nothing.
#[derive(Clone, Copy, Debug)]
pub struct EnvironmentIdentity<'a> {
    pub environment_id: &'a str,
    pub public_key: &'a str,
}

impl EnvironmentIdentity<'_> {
    /// Names the identity in keys and in the environment's credential.
    pub fn digest(&self) -> String {
        digest(&[self.environment_id, self.public_key])
    }
}

/// The one account an environment identity is linked to, and the credential
/// it was given there.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct EnvironmentOwner {
    pub user_id: String,
    pub environment_id: String,
    pub public_key: String,
    pub credential: Credential,
}

/// Hex SHA-256 of the secret half of an environment credential.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Credential(pub String);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TunnelOwner {
    pub user_id: String,
    pub environment_id: String,
}

/// A link to write.
pub struct LinkChange<'a> {
    pub user_id: &'a str,
    pub identity: EnvironmentIdentity<'a>,
    pub label: &'a str,
    pub capabilities: LinkCapabilities,
    pub endpoint: &'a ManagedEndpoint,
    /// The name of the environment's address, when this server carries the
    /// traffic.
    pub endpoint_key: Option<&'a str>,
    pub machine: Option<String>,
    pub credential: Credential,
    pub now: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub enum LinkOutcome {
    Linked {
        environment: Box<Environment>,
        /// The account that had the machine before, if it was another.
        taken_from: Option<String>,
    },
    /// The account already links this id under another key.
    OtherKey,
}

impl Records {
    fn account_key(&self, user_id: &str) -> String {
        self.key("account", &[user_id])
    }

    fn owner_key(&self, identity_digest: &str) -> String {
        format!("{}environment:{identity_digest}", self.singleton(""))
    }

    fn endpoint_key(&self, endpoint_key: &str) -> String {
        self.key("endpoint", &[endpoint_key])
    }

    pub async fn account(&self, user_id: &str) -> Result<Account, StoreError> {
        Ok(self.load_account(user_id).await?.value.unwrap_or_default())
    }

    async fn load_account(&self, user_id: &str) -> Result<Loaded<Account>, StoreError> {
        self.load(&self.account_key(user_id), "account").await
    }

    pub async fn environment(
        &self,
        user_id: &str,
        environment_id: &str,
    ) -> Result<Option<Environment>, StoreError> {
        Ok(self
            .account(user_id)
            .await?
            .environments
            .remove(environment_id))
    }

    /// Who an environment identity, named by its digest, is linked to.
    pub async fn environment_owner(
        &self,
        identity_digest: &str,
    ) -> Result<Option<EnvironmentOwner>, StoreError> {
        Ok(self
            .load(&self.owner_key(identity_digest), "environment")
            .await?
            .value)
    }

    /// The environment a public address leads to, or did until its host shut
    /// down.
    pub async fn environment_at(
        &self,
        endpoint_key: &str,
    ) -> Result<Option<(TunnelOwner, Environment)>, StoreError> {
        let owner = self
            .load::<TunnelOwner>(&self.endpoint_key(endpoint_key), "endpoint")
            .await?
            .value;
        let Some(owner) = owner else {
            return Ok(None);
        };
        let environment = self
            .environment(&owner.user_id, &owner.environment_id)
            .await?;
        Ok(environment
            .filter(|environment| environment.endpoint_key.as_deref() == Some(endpoint_key))
            .map(|environment| (owner, environment)))
    }

    /// Link an environment, replace its credential, and take it away from
    /// any other account that holds the same identity.
    pub async fn link(&self, change: &LinkChange<'_>) -> Result<LinkOutcome, StoreError> {
        let identity_digest = change.identity.digest();
        let owner_key = self.owner_key(&identity_digest);
        let account_key = self.account_key(change.user_id);
        for _ in 0..ATTEMPTS {
            let owner = self
                .load::<EnvironmentOwner>(&owner_key, "environment")
                .await?;
            let mut loaded = self.load_account(change.user_id).await?;
            let mut account = loaded.value.take().unwrap_or_default();
            let existing = account.environments.remove(change.identity.environment_id);
            if existing
                .as_ref()
                .is_some_and(|existing| existing.public_key != change.identity.public_key)
            {
                return Ok(LinkOutcome::OtherKey);
            }
            let mut batch = Batch::default();
            batch.unchanged(&owner_key, &owner);
            batch.unchanged(&account_key, &loaded);
            let mut hold_webhooks = existing.as_ref().is_some_and(|link| link.hold_webhooks);

            // The key proves it is the same machine, so an account switch
            // moves it: the earlier account loses the link.
            let taken_from = owner
                .value
                .map(|owner| owner.user_id)
                .filter(|user_id| user_id != change.user_id);
            if let Some(user_id) = &taken_from {
                let other_key = self.account_key(user_id);
                let other = self.load_account(user_id).await?;
                batch.unchanged(&other_key, &other);
                let mut other = other.value.unwrap_or_default();
                if other
                    .environments
                    .get(change.identity.environment_id)
                    .is_some_and(|link| link.public_key == change.identity.public_key)
                    && let Some(lost) = other.environments.remove(change.identity.environment_id)
                {
                    hold_webhooks |= lost.hold_webhooks;
                    self.forget_endpoint(&mut batch, lost.endpoint_key.as_deref());
                    batch.set(&other_key, &encode(&other)?);
                }
            }

            let had = existing
                .as_ref()
                .and_then(|link| link.endpoint_key.as_deref());
            if had != change.endpoint_key {
                self.forget_endpoint(&mut batch, had);
            }
            if let Some(endpoint_key) = change.endpoint_key {
                let owner = encode(&TunnelOwner {
                    user_id: change.user_id.to_owned(),
                    environment_id: change.identity.environment_id.to_owned(),
                })?;
                batch.set(&self.endpoint_key(endpoint_key), &owner);
            }
            let environment = Environment {
                public_key: change.identity.public_key.to_owned(),
                label: change.label.to_owned(),
                endpoint: change.endpoint.clone(),
                notifications: change.capabilities.notifications_enabled,
                live_activities: change.capabilities.live_activities_enabled,
                hold_webhooks,
                linked_at: existing.map_or(change.now, |existing| existing.linked_at),
                updated_at: change.now,
                endpoint_key: change.endpoint_key.map(str::to_owned),
                machine: change.machine.clone(),
            };
            account.environments.insert(
                change.identity.environment_id.to_owned(),
                environment.clone(),
            );
            batch.set(&account_key, &encode(&account)?);
            batch.set(
                &owner_key,
                &encode(&EnvironmentOwner {
                    user_id: change.user_id.to_owned(),
                    environment_id: change.identity.environment_id.to_owned(),
                    public_key: change.identity.public_key.to_owned(),
                    credential: change.credential.clone(),
                })?,
            );
            if self.commit(batch).await? {
                return Ok(LinkOutcome::Linked {
                    environment: Box::new(environment),
                    taken_from,
                });
            }
        }
        Err(StoreError::Contended)
    }

    /// Forget whose a name was, and what waits for it.
    fn forget_endpoint(&self, batch: &mut Batch, endpoint_key: Option<&str>) {
        if let Some(endpoint_key) = endpoint_key {
            batch.delete(&self.endpoint_key(endpoint_key));
            batch.delete(&self.held_key(endpoint_key));
        }
    }

    /// Remove a link and its credential.  `None` when there was
    /// no link.
    pub async fn unlink(
        &self,
        user_id: &str,
        environment_id: &str,
    ) -> Result<Option<Environment>, StoreError> {
        let account_key = self.account_key(user_id);
        for _ in 0..ATTEMPTS {
            let mut loaded = self.load_account(user_id).await?;
            let mut account = loaded.value.take().unwrap_or_default();
            let Some(link) = account.environments.remove(environment_id) else {
                return Ok(None);
            };
            let identity = EnvironmentIdentity {
                environment_id,
                public_key: &link.public_key,
            };
            let owner_key = self.owner_key(&identity.digest());
            let owner = self
                .load::<EnvironmentOwner>(&owner_key, "environment")
                .await?;
            let mut batch = Batch::default();
            batch.unchanged(&account_key, &loaded);
            batch.unchanged(&owner_key, &owner);
            batch.set(&account_key, &encode(&account)?);
            if owner.value.is_some_and(|owner| owner.user_id == user_id) {
                batch.delete(&owner_key);
                batch.delete(&self.activity_key(&identity.digest()));
            }
            self.forget_endpoint(&mut batch, link.endpoint_key.as_deref());
            if self.commit(batch).await? {
                return Ok(Some(link));
            }
        }
        Err(StoreError::Contended)
    }

    /// Delete every link and phone of an account.
    pub async fn forget_account(&self, user_id: &str) -> Result<(), StoreError> {
        for environment in self.account(user_id).await?.environments.keys() {
            self.unlink(user_id, environment).await?;
        }
        for device in self.devices(user_id).await? {
            self.unregister_device(user_id, &device.device_id).await?;
        }
        Ok(())
    }

    /// Change one link.  `change` returns `false` to leave it as it is.
    /// `None` when there is no such link.
    pub async fn update_environment(
        &self,
        user_id: &str,
        environment_id: &str,
        mut change: impl FnMut(&mut Environment) -> bool,
    ) -> Result<Option<Environment>, StoreError> {
        let key = self.account_key(user_id);
        for _ in 0..ATTEMPTS {
            let mut loaded = self.load_account(user_id).await?;
            let mut account = loaded.value.take().unwrap_or_default();
            let Some(environment) = account.environments.get_mut(environment_id) else {
                return Ok(None);
            };
            if !change(environment) {
                return Ok(Some(environment.clone()));
            }
            let changed = environment.clone();
            let mut batch = Batch::default();
            batch.unchanged(&key, &loaded);
            batch.set(&key, &encode(&account)?);
            if self.commit(batch).await? {
                return Ok(Some(changed));
            }
        }
        Err(StoreError::Contended)
    }
}
