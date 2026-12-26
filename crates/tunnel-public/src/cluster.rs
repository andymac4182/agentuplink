//! Which relays of a cluster carry requests of public addresses through the
//! HTTP proxy.
//!
//! A request can arrive at one relay for a device that is connected to
//! another, and a relay from before the proxy refuses it there.  So each relay
//! that knows the proxy says so in Redis under the name of its process, and
//! nobody sends a request that way to one that has not.  While some relays of
//! a cluster are older, their devices go on with byte streams.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use tokio::sync::watch;
use uuid::Uuid;

use crate::{
    adapter::BoxFuture,
    store::{Store, StoreError},
};

/// What a relay knows of the proxy, as it says it: 1 for requests, 2 for
/// connections as well.
const REQUESTS: u32 = 1;
const CONNECTIONS: u32 = 2;
const KNOWN_FOR: i64 = 60;
const SAY_AGAIN: Duration = Duration::from_secs(20);
/// More processes than a cluster has in the life of one of them.
const MAX_KNOWN: usize = 1024;

/// Where devices are connected.
pub trait Whereabouts: Send + Sync {
    /// The other relay that a device is connected to, by the name that relay
    /// gives itself.  `None` for one that is connected here or nowhere, and
    /// when that cannot be told: the request then meets the same trouble.
    fn elsewhere(&self, tenant: Uuid, device: Uuid) -> BoxFuture<'_, Option<String>>;
}

pub struct Cluster {
    store: Store,
    name: String,
    whereabouts: Arc<dyn Whereabouts>,
    /// What relays that know the proxy said.  A process never unlearns it, and
    /// its name is never used again.
    known: watch::Sender<BTreeMap<String, u32>>,
}

impl Cluster {
    pub fn new(store: Store, name: String, whereabouts: Arc<dyn Whereabouts>) -> Self {
        Self {
            store,
            name,
            whereabouts,
            known: watch::Sender::default(),
        }
    }

    fn key(&self, relay: &str) -> String {
        self.store.key("http-proxy-relay", &[relay])
    }

    /// Say that this relay knows the proxy.
    pub async fn say(&self) -> Result<(), StoreError> {
        let mut say = redis::cmd("SET");
        say.arg(self.key(&self.name)).arg(CONNECTIONS);
        say.arg("EX").arg(KNOWN_FOR);
        self.store.query(&say).await
    }

    pub async fn keep_saying(self: Arc<Self>) {
        loop {
            tokio::time::sleep(SAY_AGAIN).await;
            if let Err(error) = self.say().await {
                tracing::warn!("public: the other relays may use byte streams: {error}");
            }
        }
    }

    /// Whether requests for a device can go through the proxy.
    pub async fn can_proxy(&self, tenant: Uuid, device: Uuid) -> bool {
        self.knows(tenant, device, REQUESTS).await
    }

    /// Whether the proxy can have a device open connections.
    pub async fn can_connect(&self, tenant: Uuid, device: Uuid) -> bool {
        self.knows(tenant, device, CONNECTIONS).await
    }

    async fn knows(&self, tenant: Uuid, device: Uuid, wanted: u32) -> bool {
        let Some(relay) = self.whereabouts.elsewhere(tenant, device).await else {
            return true;
        };
        if let Some(known) = self.known.borrow().get(&relay) {
            return *known >= wanted;
        }
        let mut ask = redis::cmd("GET");
        ask.arg(self.key(&relay));
        let said: Result<Option<u32>, _> = self.store.query(&ask).await;
        let said = said.ok().flatten().unwrap_or_default();
        if said >= REQUESTS {
            self.known.send_modify(|known| {
                if known.len() >= MAX_KNOWN {
                    known.clear();
                }
                known.insert(relay, said);
            });
        }
        said >= wanted
    }
}
