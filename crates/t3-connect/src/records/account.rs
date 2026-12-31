use std::collections::BTreeMap;

use crate::contract::{
    time::iso,
    wire::{LinkCapabilities, ManagedEndpoint},
};
use chrono::{DateTime, Duration, SubsecRound, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{ATTEMPTS, Batch, Loaded, Records, StoreError, digest, encode};

/// Everything one account has linked, by environment id.  One document, so
/// a limit on the account holds against concurrent links.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Account {
    pub environments: BTreeMap<String, Environment>,
    // The wire timestamp has millisecond precision. Keep its watermark after
    // unlink so a same-tick relink cannot be mistaken for the removed link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    linked_through: Option<DateTime<Utc>>,
    // Private to the account document. Older links have no join generation.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    machine_joins: BTreeMap<String, Uuid>,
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
    pub mode: LinkMode,
}

/// An ordinary link may create or replace a link. A renewal may update only
/// the link generation whose timestamp the caller observed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LinkMode {
    Ordinary,
    Renew { linked_at: DateTime<Utc> },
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
    /// A conditional renewal no longer names the active link generation.
    LinkRemoved,
}

#[derive(Clone, Debug)]
pub enum UnlinkOutcome {
    Unlinked(Environment),
    NotLinked,
    /// The requested timestamp is absent or names an older link generation.
    Stale,
}

/// A manager notification must also match the current machine association.
#[derive(Clone, Copy)]
pub(crate) enum Removal<'a> {
    User(Option<&'a str>),
    Machine(&'a str),
}

impl Removal<'_> {
    pub fn conditional(self) -> bool {
        !matches!(self, Self::User(None))
    }

    pub fn matches(self, link: &Environment) -> bool {
        match self {
            Self::User(None) => true,
            Self::User(Some(expected)) => iso(link.linked_at) == expected,
            Self::Machine(id) => link.machine.as_deref() == Some(id),
        }
    }
}

impl Records {
    pub(super) fn account_key(&self, user_id: &str) -> String {
        self.key("account", &[user_id])
    }

    pub(super) fn owner_key(&self, identity_digest: &str) -> String {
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
        self.link_in(change, None, None).await
    }

    /// An endpoint plan is tied to its original account and device. Unlike a
    /// plain document edit it cannot be retried against a new snapshot.
    pub(crate) async fn link_in(
        &self,
        change: &LinkChange<'_>,
        mut endpoint: Option<Batch>,
        machine_generation: Option<Uuid>,
    ) -> Result<LinkOutcome, StoreError> {
        let identity_digest = change.identity.digest();
        let owner_key = self.owner_key(&identity_digest);
        let account_key = self.account_key(change.user_id);
        let attempts = if endpoint.is_some() { 1 } else { ATTEMPTS };
        for _ in 0..attempts {
            let (owner, loaded) = self
                .load_pair::<EnvironmentOwner, Account>(
                    (&owner_key, "environment"),
                    (&account_key, "account"),
                )
                .await?;
            let mut account = loaded.value.unwrap_or_default();
            let existing = account.environments.remove(change.identity.environment_id);
            if existing
                .as_ref()
                .is_some_and(|existing| existing.public_key != change.identity.public_key)
            {
                return Ok(LinkOutcome::OtherKey);
            }
            if let LinkMode::Renew { linked_at } = change.mode
                && !(existing
                    .as_ref()
                    .is_some_and(|existing| existing.linked_at == linked_at)
                    && owner
                        .value
                        .as_ref()
                        .is_some_and(|owner| owner.user_id == change.user_id))
            {
                return Ok(LinkOutcome::LinkRemoved);
            }
            let mut batch = endpoint.take().unwrap_or_default();
            batch.unchanged_raw(&owner_key, owner.raw);
            batch.unchanged_raw(&account_key, loaded.raw);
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
                batch.unchanged_raw(&other_key, other.raw);
                let mut other = other.value.unwrap_or_default();
                if other
                    .environments
                    .get(change.identity.environment_id)
                    .is_some_and(|link| link.public_key == change.identity.public_key)
                    && let Some(lost) = other.environments.remove(change.identity.environment_id)
                {
                    hold_webhooks |= lost.hold_webhooks;
                    other.machine_joins.remove(change.identity.environment_id);
                    other.linked_through = other.linked_through.max(Some(lost.linked_at));
                    self.forget_endpoint(&mut batch, lost.endpoint_key.as_deref());
                    batch.set_owned(&other_key, encode(&other)?);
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
                batch.set_owned(&self.endpoint_key(endpoint_key), owner);
            }
            let linked_at = match existing.as_ref() {
                Some(link) => link.linked_at,
                None => {
                    let previous = account
                        .environments
                        .values()
                        .map(|link| link.linked_at)
                        .chain(account.linked_through)
                        .max();
                    match previous {
                        Some(previous) => change.now.max(
                            previous
                                .trunc_subsecs(3)
                                .checked_add_signed(Duration::milliseconds(1))
                                .ok_or(StoreError::Corrupt("link timestamp"))?,
                        ),
                        None => change.now,
                    }
                }
            };
            account.linked_through = account.linked_through.max(Some(linked_at));
            let machine = match change.mode {
                // A renewal belongs to the original join. A second machine
                // may have joined and still be waiting for its own link.
                LinkMode::Renew { .. } => existing.and_then(|link| link.machine),
                LinkMode::Ordinary => {
                    account.machine_joins.remove(change.identity.environment_id);
                    if let Some(generation) = machine_generation {
                        account
                            .machine_joins
                            .insert(change.identity.environment_id.to_owned(), generation);
                    }
                    change.machine.clone()
                }
            };
            let environment = Environment {
                public_key: change.identity.public_key.to_owned(),
                label: change.label.to_owned(),
                endpoint: change.endpoint.clone(),
                notifications: change.capabilities.notifications_enabled,
                live_activities: change.capabilities.live_activities_enabled,
                hold_webhooks,
                linked_at,
                updated_at: change.now,
                endpoint_key: change.endpoint_key.map(str::to_owned),
                machine,
            };
            account.environments.insert(
                change.identity.environment_id.to_owned(),
                environment.clone(),
            );
            batch.set_owned(&account_key, encode(&account)?);
            batch.set_owned(
                &owner_key,
                encode(&EnvironmentOwner {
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
            batch.delete(&self.endpoint_device_key(endpoint_key));
            batch.delete(&self.held_key(endpoint_key));
        }
    }

    /// Remove a link and its credential. A conditional removal is `Stale`
    /// when its timestamp no longer names the active generation.
    pub async fn unlink(
        &self,
        user_id: &str,
        environment_id: &str,
        linked_at: Option<&str>,
    ) -> Result<UnlinkOutcome, StoreError> {
        self.unlink_in(user_id, environment_id, Removal::User(linked_at), None)
            .await
    }

    pub(crate) async fn unlink_in(
        &self,
        user_id: &str,
        environment_id: &str,
        removal: Removal<'_>,
        mut endpoint: Option<Batch>,
    ) -> Result<UnlinkOutcome, StoreError> {
        let account_key = self.account_key(user_id);
        let attempts = if endpoint.is_some() { 1 } else { ATTEMPTS };
        for _ in 0..attempts {
            let loaded = self.load_account(user_id).await?;
            let mut account = loaded.value.unwrap_or_default();
            let Some(link) = account.environments.remove(environment_id) else {
                return Ok(if removal.conditional() {
                    UnlinkOutcome::Stale
                } else {
                    UnlinkOutcome::NotLinked
                });
            };
            if !removal.matches(&link) {
                return Ok(UnlinkOutcome::Stale);
            }
            let generation = account.machine_joins.remove(environment_id);
            account.linked_through = account.linked_through.max(Some(link.linked_at));
            let identity = EnvironmentIdentity {
                environment_id,
                public_key: &link.public_key,
            };
            let digest = identity.digest();
            let owner_key = self.owner_key(&digest);
            let owner = self
                .load::<EnvironmentOwner>(&owner_key, "environment")
                .await?;
            let mut batch = endpoint.take().unwrap_or_default();
            batch.unchanged_raw(&account_key, loaded.raw);
            batch.unchanged_raw(&owner_key, owner.raw);
            batch.set_owned(&account_key, encode(&account)?);
            if owner.value.is_some_and(|owner| owner.user_id == user_id) {
                batch.delete(&owner_key);
                batch.delete(&self.activity_key(&digest));
                if let Some(machine) = &link.machine
                    && !self
                        .forget_machine(&digest, machine, generation, &mut batch)
                        .await?
                    && matches!(removal, Removal::Machine(_))
                {
                    return Ok(UnlinkOutcome::Stale);
                }
            } else if matches!(removal, Removal::Machine(_)) {
                return Ok(UnlinkOutcome::Stale);
            }
            self.forget_endpoint(&mut batch, link.endpoint_key.as_deref());
            if self.commit(batch).await? {
                return Ok(UnlinkOutcome::Unlinked(link));
            }
        }
        Err(StoreError::Contended)
    }

    /// Delete every link and phone of an account.
    pub async fn forget_account(&self, user_id: &str) -> Result<(), StoreError> {
        for environment in self.account(user_id).await?.environments.keys() {
            self.unlink(user_id, environment, None).await?;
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
            let loaded = self.load_account(user_id).await?;
            let mut account = loaded.value.unwrap_or_default();
            let Some(environment) = account.environments.get_mut(environment_id) else {
                return Ok(None);
            };
            if !change(environment) {
                return Ok(Some(environment.clone()));
            }
            let changed = environment.clone();
            let mut batch = Batch::default();
            batch.unchanged_raw(&key, loaded.raw);
            batch.set_owned(&key, encode(&account)?);
            if self.commit(batch).await? {
                return Ok(Some(changed));
            }
        }
        Err(StoreError::Contended)
    }
}
