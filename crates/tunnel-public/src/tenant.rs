//! Everything a request to one tenant needs.

use std::{
    collections::hash_map::RandomState,
    hash::BuildHasher,
    net::IpAddr,
    sync::{Arc, OnceLock},
};

use arc_swap::ArcSwapOption;
use http::HeaderMap;
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{AddressAccess, AddressAddition, PublicAddress, RedisCatalog};
use tunnel_connector::{ConnectorToken, LoopbackOrigin};
use uuid::Uuid;

use crate::{
    adapter::Opened,
    digest::base64url,
    edge::Edge,
    identity::{AccessError, Identity},
    keys::Keys,
    passkeys::Passkeys,
    provider::Provider,
    service::Shared,
    settings::TenantSettings,
    share::Network,
    store::{Store, StoreError},
    tunnels::Tunnels,
};

/// Attempts at a name that others take and give up at the same time.
const RESERVE_ATTEMPTS: usize = 4;
const WINDOW_SECONDS: u32 = 5 * 60;

#[derive(Clone)]
struct OwnerEntry {
    name: Box<str>,
    account: Arc<str>,
}

/// Whose each name was when it was last served.
///
/// Only a guess at which person to read while the address itself is being
/// read. Both reads start after the request came, and the address says whose
/// it is now: a guess that was wrong costs a second read and decides nothing.
#[derive(Default)]
pub(crate) struct Owners(OnceLock<OwnersTable>);

struct OwnersTable {
    hasher: RandomState,
    buckets: Box<[ArcSwapOption<Vec<OwnerEntry>>]>,
}

impl OwnersTable {
    const BUCKETS: usize = 256;
    const BUCKET_CAP: usize = 16;

    fn new() -> Self {
        Self {
            hasher: RandomState::new(),
            buckets: (0..Self::BUCKETS)
                .map(|_| ArcSwapOption::empty())
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        }
    }

    #[inline]
    fn bucket_index(&self, name: &str) -> usize {
        BuildHasher::hash_one(&self.hasher, name) as usize & (Self::BUCKETS - 1)
    }
}

impl Owners {
    fn guess(&self, name: &str) -> Option<Arc<str>> {
        let table = self.0.get()?;
        let bucket = table.buckets[table.bucket_index(name)].load();
        bucket
            .as_ref()?
            .iter()
            .find(|entry| entry.name.as_ref() == name)
            .map(|entry| Arc::clone(&entry.account))
    }

    fn saw(&self, name: &str, account: &str) {
        let table = self.0.get_or_init(OwnersTable::new);
        let bucket = &table.buckets[table.bucket_index(name)];
        if bucket.load().as_ref().is_some_and(|entries| {
            entries
                .iter()
                .any(|entry| entry.name.as_ref() == name && entry.account.as_ref() == account)
        }) {
            return;
        }
        let _ = bucket.rcu(|current| {
            if current.as_ref().is_some_and(|entries| {
                entries
                    .iter()
                    .any(|entry| entry.name.as_ref() == name && entry.account.as_ref() == account)
            }) {
                return current.clone();
            }
            let mut next = current
                .as_ref()
                .map_or_else(Vec::new, |entries| entries.as_ref().clone());
            if let Some(entry) = next.iter_mut().find(|entry| entry.name.as_ref() == name) {
                entry.account = Arc::from(account);
            } else {
                if next.len() >= OwnersTable::BUCKET_CAP {
                    next.remove(0);
                }
                next.push(OwnerEntry {
                    name: name.into(),
                    account: Arc::from(account),
                });
            }
            Some(Arc::new(next))
        });
    }

    fn forget(&self, name: &str) {
        let Some(table) = self.0.get() else {
            return;
        };
        let bucket = &table.buckets[table.bucket_index(name)];
        if !bucket
            .load()
            .as_ref()
            .is_some_and(|entries| entries.iter().any(|entry| entry.name.as_ref() == name))
        {
            return;
        }
        let _ = bucket.rcu(|current| {
            let entries = current.as_ref()?;
            let next: Vec<_> = entries
                .iter()
                .filter(|entry| entry.name.as_ref() != name)
                .cloned()
                .collect();
            if next.len() == entries.len() {
                current.clone()
            } else if next.is_empty() {
                None
            } else {
                Some(Arc::new(next))
            }
        });
    }
}

/// One tenant.  A request finds it by the address it was sent to, and from
/// there on nothing else.
pub struct Tenant {
    pub service: Arc<Shared>,
    pub settings: TenantSettings,
    pub id: Uuid,
    /// The tenant's own address, and the issuer of its tokens.
    pub origin: String,
    pub keys: Arc<Keys>,
    /// Holds this tenant's records and cannot name another's.
    pub store: Store,
    pub identity: Identity,
    pub provider: Option<Provider>,
    pub(crate) passkeys: Option<Passkeys>,
    pub tunnels: Arc<Tunnels>,
    pub edge: Edge,
    pub adapter: Option<Arc<dyn Opened>>,
    pub(crate) owners: Owners,
    pub(crate) drains: crate::held::Drains,
    /// Cancelled when open connections must not go on.
    pub(crate) streams: CancellationToken,
}

/// An address someone wants.
pub struct Wanted<'a> {
    pub name: &'a str,
    pub account: &'a str,
    pub origin: LoopbackOrigin,
    pub access: AddressAccess,
    /// Paths that anyone may send to, kept while the device is away.
    pub hold: &'a str,
    /// The device it must be for.  Any new one otherwise.
    pub device: Option<Uuid>,
}

impl Wanted<'_> {
    /// Insert only if the name is free. A caller that already chose the
    /// exact device to retire must never displace an intervening address,
    /// even if its relay is using a different key generation.
    ///
    /// # Errors
    /// Redis or an invalid address.
    pub async fn insert(
        &self,
        catalog: &RedisCatalog,
        tenant: Uuid,
        generation: u32,
        most: u32,
    ) -> Result<Reserved, AccessError> {
        let origin = self.origin.socket_addr();
        let address = PublicAddress {
            tenant_id: tenant,
            device_id: self.device.unwrap_or_else(Uuid::new_v4),
            name: self.name.to_owned(),
            account: self.account.to_owned(),
            origin_host: origin.ip().to_string(),
            origin_port: origin.port(),
            access: self.access,
            hold: self.hold.to_owned(),
            generation,
        };
        Ok(match catalog.add_public_address(&address, most).await? {
            AddressAddition::Added => Reserved::Address(address),
            AddressAddition::Limit => Reserved::Limit,
            AddressAddition::NameTaken(_) => Reserved::Taken,
        })
    }
}

pub enum Reserved {
    Address(PublicAddress),
    /// The name belongs to another account or device.
    Taken,
    /// The account has as many as it may.
    Limit,
}

impl Tenant {
    /// The host, and the port if clients need one, of an address.
    #[must_use]
    pub fn public_host(&self, name: &str) -> String {
        let config = &self.service.config;
        let origin = config.origin(&config.address_label(name, &self.settings.label));
        origin.trim_start_matches("https://").to_owned()
    }

    /// The address of this name, if it is served now.  One of a person who is
    /// not let in any more is not.
    ///
    /// # Errors
    /// Redis.
    pub async fn address(&self, name: &str) -> Result<Option<PublicAddress>, AccessError> {
        let found = self.tunnels.catalog().public_address_named(self.id, name);
        let Some(owner) = self.owners.guess(name) else {
            let served = self.served(found.await?).await?;
            if let Some(address) = &served {
                self.owners.saw(name, &address.account);
            }
            return Ok(served);
        };
        let (found, allowed) = tokio::join!(found, self.identity.is_allowed(&owner));
        match found? {
            Some(address) if *address.account == *owner => {
                let current = address.generation == self.settings.key_generation;
                Ok((current && allowed?).then_some(address))
            }
            found => {
                self.owners.forget(name);
                self.served(found).await
            }
        }
    }

    /// As [`Self::address`], by its device.
    ///
    /// # Errors
    /// Redis.
    pub async fn address_of(&self, device: Uuid) -> Result<Option<PublicAddress>, AccessError> {
        let found = self.tunnels.catalog().public_address(self.id, device);
        self.served(found.await?).await
    }

    async fn served(
        &self,
        found: Option<PublicAddress>,
    ) -> Result<Option<PublicAddress>, AccessError> {
        let Some(address) = found.filter(|it| it.generation == self.settings.key_generation) else {
            return Ok(None);
        };
        Ok(self
            .identity
            .is_allowed(&address.account)
            .await?
            .then_some(address))
    }

    /// Get an address, or lead the one that is there to its service's present
    /// place.
    ///
    /// # Errors
    /// Redis.
    pub async fn reserve(&self, wanted: &Wanted<'_>) -> Result<Reserved, AccessError> {
        let catalog = self.tunnels.catalog();
        let generation = self.settings.key_generation;
        for _ in 0..RESERVE_ATTEMPTS {
            let found = catalog.public_address_named(self.id, wanted.name).await?;
            if let Some(mut found) = found {
                // The keys that made its connector's secret are gone.
                if found.generation != generation {
                    self.end(found.device_id).await?;
                    continue;
                }
                if found.account != wanted.account
                    || wanted.device.is_some_and(|it| it != found.device_id)
                {
                    return Ok(Reserved::Taken);
                }
                if !self.move_to(&mut found, wanted.origin).await? {
                    continue;
                }
                return Ok(Reserved::Address(found));
            }
            let most = self.settings.max_tunnels_per_user;
            match wanted.insert(catalog, self.id, generation, most).await? {
                Reserved::Taken => continue,
                other => return Ok(other),
            }
        }
        Err(AccessError::Store)
    }

    /// Lead an address to another place on its device.  A connected device
    /// learns it at once; any other learns it when it joins.  `false` when
    /// the address has ended.
    ///
    /// # Errors
    /// Redis.
    pub async fn move_to(
        &self,
        address: &mut PublicAddress,
        origin: LoopbackOrigin,
    ) -> Result<bool, AccessError> {
        let to = origin.socket_addr();
        let host = to.ip().to_string();
        if (&host, to.port()) != (&address.origin_host, address.origin_port) {
            let moved = self
                .tunnels
                .catalog()
                .move_public_address(self.id, address.device_id, (&host, to.port()))
                .await?;
            if !moved {
                return Ok(false);
            }
            (address.origin_host, address.origin_port) = (host, to.port());
        }
        let (tunnels, device) = (self.tunnels.clone(), address.device_id);
        tokio::spawn(async move {
            let _ = tunnels.move_origin(device, &origin).await;
        });
        Ok(true)
    }

    /// End a device with its address, sessions and streams, for good.
    ///
    /// # Errors
    /// Redis.
    pub async fn end(&self, device: Uuid) -> Result<(), AccessError> {
        Ok(self.tunnels.revoke(device).await?)
    }

    /// What a device joins with.
    #[must_use]
    pub fn connector_token(&self, device: Uuid) -> String {
        ConnectorToken {
            server: self.origin.clone(),
            tunnel_id: device,
            secret: self.keys.connector_secret(device),
        }
        .encode()
    }

    /// Count one attempt of a client's network and say whether it is within
    /// `limit` for five minutes.
    ///
    /// # Errors
    /// Redis.
    pub async fn within_rate(
        &self,
        limiter: &str,
        client: ClientAddress,
        limit: u32,
    ) -> Result<bool, StoreError> {
        let network = Network::of(client.0).to_string();
        let network = base64url(&self.keys.derive("network", &network));
        self.store
            .within_rate(limiter, &network, limit, WINDOW_SECONDS)
            .await
    }
}

/// Who a connection comes from, as far as this server can tell.
#[derive(Clone, Copy, Debug)]
pub struct ClientAddress(pub IpAddr);

/// The id errors name, from the caller's trace when it has one.
#[derive(Clone, Debug)]
pub struct TraceId(pub String);

impl TraceId {
    #[must_use]
    pub fn of(headers: &HeaderMap) -> Self {
        let from_caller = headers
            .get("traceparent")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split('-').nth(1))
            .filter(|id| {
                id.len() == 32
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    && id.bytes().any(|b| b != b'0')
            });
        Self(from_caller.map_or_else(|| Uuid::new_v4().simple().to_string(), str::to_owned))
    }
}

/// The credentials of an `Authorization` header with this scheme.
#[must_use]
pub fn authorization<'a>(headers: &'a HeaderMap, scheme: &str) -> Option<&'a str> {
    let value = headers.get(http::header::AUTHORIZATION)?.to_str().ok()?;
    let (given, token) = value.split_once(' ')?;
    given
        .eq_ignore_ascii_case(scheme)
        .then_some(token.trim())
        .filter(|token| !token.is_empty())
}

#[cfg(test)]
mod tests {
    use http::{HeaderValue, header};

    use super::*;

    #[test]
    fn a_trace_id_is_the_callers_or_new() {
        let mut headers = HeaderMap::new();
        assert_eq!(TraceId::of(&headers).0.len(), 32);
        let id = "0af7651916cd43dd8448eb211c80319c";
        headers.insert(
            "traceparent",
            HeaderValue::try_from(format!("00-{id}-b7ad6b7169203331-01")).unwrap(),
        );
        assert_eq!(TraceId::of(&headers).0, id);
        headers.insert("traceparent", HeaderValue::from_static("00-<x>-1-01"));
        assert_ne!(TraceId::of(&headers).0, "<x>");
    }

    #[test]
    fn a_scheme_is_matched_without_case() {
        let mut headers = HeaderMap::new();
        assert_eq!(authorization(&headers, "bearer"), None);
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("bearer t"));
        assert_eq!(authorization(&headers, "Bearer"), Some("t"));
        assert_eq!(authorization(&headers, "dpop"), None);
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer "));
        assert_eq!(authorization(&headers, "bearer"), None);
    }

    #[test]
    fn a_guess_follows_the_newest_owner_and_can_be_forgotten() {
        let owners = Owners::default();
        assert!(owners.0.get().is_none());
        assert_eq!(owners.guess("laptop"), None);
        owners.saw("laptop", "ann");
        owners.saw("laptop", "bob");
        assert_eq!(owners.guess("laptop").as_deref(), Some("bob"));
        owners.forget("laptop");
        assert_eq!(owners.guess("laptop"), None);
    }

    #[test]
    fn a_same_owner_is_idempotent() {
        let owners = Owners::default();
        owners.saw("laptop", "ann");
        let table = owners.0.get().unwrap();
        let bucket = &table.buckets[table.bucket_index("laptop")];
        let before_bucket = bucket.load().as_ref().unwrap().clone();
        let before_account = owners.guess("laptop").unwrap();
        owners.saw("laptop", "ann");
        let after_bucket = bucket.load().as_ref().unwrap().clone();
        let after_account = owners.guess("laptop").unwrap();
        assert!(Arc::ptr_eq(&before_bucket, &after_bucket));
        assert!(Arc::ptr_eq(&before_account, &after_account));
    }

    #[test]
    fn colliding_names_coexist_and_forgetting_one_keeps_the_other() {
        let owners = Owners::default();
        let table = owners.0.get_or_init(OwnersTable::new);
        let names = names_in_one_bucket(table, 2);
        assert_eq!(table.bucket_index(&names[0]), table.bucket_index(&names[1]));
        owners.saw(&names[0], "ann");
        owners.saw(&names[1], "bob");

        assert_eq!(owners.guess(&names[0]).as_deref(), Some("ann"));
        assert_eq!(owners.guess(&names[1]).as_deref(), Some("bob"));

        owners.forget(&names[0]);

        assert_eq!(owners.guess(&names[0]), None);
        assert_eq!(owners.guess(&names[1]).as_deref(), Some("bob"));
    }

    #[test]
    fn updating_a_name_keeps_its_colliding_neighbor() {
        let owners = Owners::default();
        let table = owners.0.get_or_init(OwnersTable::new);
        let names = names_in_one_bucket(table, 2);
        owners.saw(&names[0], "ann");
        owners.saw(&names[1], "bob");

        owners.saw(&names[0], "carol");

        assert_eq!(owners.guess(&names[0]).as_deref(), Some("carol"));
        assert_eq!(owners.guess(&names[1]).as_deref(), Some("bob"));
        assert_eq!(
            table.buckets[table.bucket_index(&names[0])]
                .load()
                .as_ref()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn a_bucket_evicts_only_its_oldest_entry_at_capacity() {
        let owners = Owners::default();
        let table = owners.0.get_or_init(OwnersTable::new);
        let names = names_in_one_bucket(table, OwnersTable::BUCKET_CAP + 1);
        for (index, name) in names.iter().enumerate() {
            owners.saw(name, if index == 0 { "oldest" } else { "newer" });
        }

        assert_eq!(owners.guess(&names[0]), None);
        for name in names.iter().skip(1) {
            assert_eq!(owners.guess(name).as_deref(), Some("newer"));
        }
        let bucket = &table.buckets[table.bucket_index(&names[0])];
        assert_eq!(
            bucket.load().as_ref().unwrap().len(),
            OwnersTable::BUCKET_CAP
        );
    }

    fn names_in_one_bucket(table: &OwnersTable, count: usize) -> Vec<String> {
        let first = "owner-bucket-anchor".to_owned();
        let bucket = table.bucket_index(&first);
        let mut names = vec![first];
        for suffix in 0..1_000_000 {
            if names.len() == count {
                break;
            }
            let candidate = format!("owner-bucket-{suffix}");
            if table.bucket_index(&candidate) == bucket {
                names.push(candidate);
            }
        }
        assert_eq!(names.len(), count, "could not find enough colliding names");
        names
    }
}
