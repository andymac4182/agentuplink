use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use t3_connect_core::wire::{LinkCapabilities, ManagedEndpoint, Origin};
use uuid::Uuid;

use crate::{ATTEMPTS, Batch, Loaded, Store, StoreError, digest, encode};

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
    /// Present when this server carries the traffic.
    pub tunnel: Option<Tunnel>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Tunnel {
    /// Also the device identity in the relay catalog.
    pub id: Uuid,
    /// The part of the public hostname that is this tunnel's.
    pub endpoint_key: String,
    pub origin: Origin,
    /// The host shut down and gave the tunnel back.  Its hostname stays
    /// reserved, and nothing is served until the host asks again.
    pub released: bool,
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
    /// What the environment said its endpoint is, used without a tunnel.
    pub own_endpoint: &'a ManagedEndpoint,
    /// The tunnel to have: its hostname and where it leads.
    pub tunnel: Option<LinkTunnel<'a>>,
    pub credential: Credential,
    pub now: DateTime<Utc>,
    pub max_tunnels: u32,
}

pub struct LinkTunnel<'a> {
    pub endpoint_key: &'a str,
    pub endpoint: &'a ManagedEndpoint,
    pub origin: &'a Origin,
}

#[derive(Clone, Debug)]
pub enum LinkOutcome {
    Linked(Box<Environment>),
    /// The account already links this id under another key.
    OtherKey,
    TunnelLimit,
}

impl Store {
    fn account_key(&self, user_id: &str) -> String {
        self.key("account", &[user_id])
    }

    fn owner_key(&self, identity_digest: &str) -> String {
        format!("{}environment:{identity_digest}", self.singleton(""))
    }

    fn tunnel_key(&self, id: Uuid) -> String {
        format!("{}tunnel:{}", self.singleton(""), id.simple())
    }

    fn endpoint_key(&self, endpoint_key: &str) -> String {
        self.key("endpoint", &[endpoint_key])
    }

    fn teardown_key(&self) -> String {
        self.singleton("teardown")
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

    /// The environment a public hostname leads to.
    pub async fn environment_at(
        &self,
        endpoint_key: &str,
    ) -> Result<Option<(TunnelOwner, Environment)>, StoreError> {
        let owner = self
            .load::<TunnelOwner>(&self.endpoint_key(endpoint_key), "endpoint")
            .await?
            .value;
        self.owned_tunnel(owner, |tunnel| tunnel.endpoint_key == endpoint_key)
            .await
    }

    /// The environment a connector's tunnel id belongs to.
    pub async fn environment_of_tunnel(
        &self,
        tunnel_id: Uuid,
    ) -> Result<Option<(TunnelOwner, Environment)>, StoreError> {
        let owner = self
            .load::<TunnelOwner>(&self.tunnel_key(tunnel_id), "tunnel")
            .await?
            .value;
        self.owned_tunnel(owner, |tunnel| tunnel.id == tunnel_id)
            .await
    }

    async fn owned_tunnel(
        &self,
        owner: Option<TunnelOwner>,
        is_it: impl Fn(&Tunnel) -> bool,
    ) -> Result<Option<(TunnelOwner, Environment)>, StoreError> {
        let Some(owner) = owner else {
            return Ok(None);
        };
        let environment = self
            .environment(&owner.user_id, &owner.environment_id)
            .await?;
        Ok(environment
            .filter(|environment| environment.tunnel.as_ref().is_some_and(is_it))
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
            let loaded = self.load_account(change.user_id).await?;
            let mut account = loaded.value.clone().unwrap_or_default();
            let existing = account.environments.remove(change.identity.environment_id);
            if existing
                .as_ref()
                .is_some_and(|existing| existing.public_key != change.identity.public_key)
            {
                return Ok(LinkOutcome::OtherKey);
            }
            let in_use = account
                .environments
                .values()
                .filter(|other| other.tunnel.is_some())
                .count();
            let had_tunnel = existing.as_ref().and_then(|link| link.tunnel.clone());
            if change.tunnel.is_some()
                && had_tunnel.is_none()
                && in_use >= usize::try_from(change.max_tunnels).unwrap_or(usize::MAX)
            {
                return Ok(LinkOutcome::TunnelLimit);
            }

            let mut batch = Batch::default();
            batch.unchanged(&owner_key, &owner);
            batch.unchanged(&account_key, &loaded);
            let mut hold_webhooks = existing.as_ref().is_some_and(|link| link.hold_webhooks);

            // The key proves it is the same machine, so an account switch
            // moves it: the earlier account loses the link and its tunnel.
            if let Some(owner) = owner.value.filter(|owner| owner.user_id != change.user_id) {
                let other_key = self.account_key(&owner.user_id);
                let other = self.load_account(&owner.user_id).await?;
                batch.unchanged(&other_key, &other);
                let mut other = other.value.unwrap_or_default();
                if other
                    .environments
                    .get(change.identity.environment_id)
                    .is_some_and(|link| link.public_key == change.identity.public_key)
                    && let Some(lost) = other.environments.remove(change.identity.environment_id)
                {
                    hold_webhooks |= lost.hold_webhooks;
                    self.forget_tunnel(&mut batch, lost.tunnel.as_ref());
                    batch.set(&other_key, &encode(&other)?);
                }
            }

            let tunnel = match &change.tunnel {
                Some(wanted) => {
                    // Under another name it is another tunnel: the keys that
                    // made both the name and its connector's are not in use
                    // any more, and that connector must not go on.
                    let kept = had_tunnel
                        .as_ref()
                        .filter(|had| had.endpoint_key == wanted.endpoint_key);
                    if kept.is_none() {
                        self.forget_tunnel(&mut batch, had_tunnel.as_ref());
                    }
                    let id = kept.map_or_else(Uuid::new_v4, |had| had.id);
                    let index = encode(&TunnelOwner {
                        user_id: change.user_id.to_owned(),
                        environment_id: change.identity.environment_id.to_owned(),
                    })?;
                    batch.set(&self.tunnel_key(id), &index);
                    batch.set(&self.endpoint_key(wanted.endpoint_key), &index);
                    Some(Tunnel {
                        id,
                        endpoint_key: wanted.endpoint_key.to_owned(),
                        origin: wanted.origin.clone(),
                        released: false,
                    })
                }
                None => {
                    self.forget_tunnel(&mut batch, had_tunnel.as_ref());
                    None
                }
            };
            let environment = Environment {
                public_key: change.identity.public_key.to_owned(),
                label: change.label.to_owned(),
                endpoint: change
                    .tunnel
                    .as_ref()
                    .map_or(change.own_endpoint, |tunnel| tunnel.endpoint)
                    .clone(),
                notifications: change.capabilities.notifications_enabled,
                live_activities: change.capabilities.live_activities_enabled,
                hold_webhooks,
                linked_at: existing.map_or(change.now, |existing| existing.linked_at),
                updated_at: change.now,
                tunnel,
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
                return Ok(LinkOutcome::Linked(Box::new(environment)));
            }
        }
        Err(StoreError::Contended)
    }

    /// Drop a tunnel's names and leave its device for [`Self::teardowns`].
    fn forget_tunnel(&self, batch: &mut Batch, tunnel: Option<&Tunnel>) {
        if let Some(tunnel) = tunnel {
            batch.delete(&self.tunnel_key(tunnel.id));
            batch.delete(&self.endpoint_key(&tunnel.endpoint_key));
            batch.delete(&self.held_key(&tunnel.endpoint_key));
            batch.add_member(&self.teardown_key(), &tunnel.id.to_string());
        }
    }

    /// Remove a link, its credential and its tunnel.  `None` when there was
    /// no link.
    pub async fn unlink(
        &self,
        user_id: &str,
        environment_id: &str,
    ) -> Result<Option<Environment>, StoreError> {
        let account_key = self.account_key(user_id);
        for _ in 0..ATTEMPTS {
            let loaded = self.load_account(user_id).await?;
            let mut account = loaded.value.clone().unwrap_or_default();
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
            self.forget_tunnel(&mut batch, link.tunnel.as_ref());
            if self.commit(batch).await? {
                return Ok(Some(link));
            }
        }
        Err(StoreError::Contended)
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
            let mut account = loaded.value.clone().unwrap_or_default();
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

    /// Take a tunnel out of use.  Its host name stays, and its id does not:
    /// a connector token names the id, so the next one is a new token.
    pub async fn release_tunnel(
        &self,
        user_id: &str,
        environment_id: &str,
    ) -> Result<(), StoreError> {
        let key = self.account_key(user_id);
        for _ in 0..ATTEMPTS {
            let loaded = self.load_account(user_id).await?;
            let mut account = loaded.value.clone().unwrap_or_default();
            let Some(tunnel) = account
                .environments
                .get_mut(environment_id)
                .and_then(|environment| environment.tunnel.as_mut())
                .filter(|tunnel| !tunnel.released)
            else {
                return Ok(());
            };
            let old = std::mem::replace(&mut tunnel.id, Uuid::new_v4());
            tunnel.released = true;
            let mut batch = Batch::default();
            batch.unchanged(&key, &loaded);
            batch.delete(&self.tunnel_key(old));
            batch.add_member(&self.teardown_key(), &old.to_string());
            batch.set(
                &self.tunnel_key(tunnel.id),
                &encode(&TunnelOwner {
                    user_id: user_id.to_owned(),
                    environment_id: environment_id.to_owned(),
                })?,
            );
            batch.set(&key, &encode(&account)?);
            if self.commit(batch).await? {
                return Ok(());
            }
        }
        Err(StoreError::Contended)
    }

    /// Tunnels whose device the relay catalog still has to revoke.
    pub async fn teardowns(&self) -> Result<Vec<Uuid>, StoreError> {
        let ids: Vec<String> = self
            .query(redis::cmd("SMEMBERS").arg(self.teardown_key()))
            .await?;
        Ok(ids.iter().filter_map(|id| id.parse().ok()).collect())
    }

    pub async fn teardown_done(&self, tunnel_id: Uuid) -> Result<(), StoreError> {
        self.query(
            redis::cmd("SREM")
                .arg(self.teardown_key())
                .arg(tunnel_id.to_string()),
        )
        .await
    }
}
