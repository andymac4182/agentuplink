//! Which relays of a cluster carry requests of public addresses through the
//! HTTP proxy.
//!
//! A request can arrive at one relay for a device that is connected to
//! another, and a relay from before the proxy refuses it there.  So each relay
//! that knows the proxy says so in Redis under the name of its process, and
//! nobody sends a request that way to one that has not.  While some relays of
//! a cluster are older, their devices go on with byte streams.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use tokio::sync::watch;
use tunnel_connector::HTTP_PROXY;
use tunnel_http_bridge::Relays;
use uuid::Uuid;

use crate::{
    adapter::BoxFuture,
    store::{Store, StoreError},
};

const KNOWN_FOR: i64 = 60;
const SAY_AGAIN: Duration = Duration::from_secs(20);
/// More processes than a cluster has in the life of one of them.
const MAX_KNOWN: usize = 1024;

/// The name of a relay's process, which is never used again.
#[must_use]
pub fn process_name(node_id: &str, boot_id: &str) -> String {
    format!("{node_id}/{boot_id}")
}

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
    /// Relays that know the proxy.  A process never unlearns it, and its name
    /// is never used again.
    known: watch::Sender<BTreeSet<String>>,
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
        say.arg(self.key(&self.name)).arg(HTTP_PROXY);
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
        match self.whereabouts.elsewhere(tenant, device).await {
            Some(relay) => self.knows(relay).await,
            None => true,
        }
    }

    async fn knows(&self, relay: String) -> bool {
        if self.known.borrow().contains(&relay) {
            return true;
        }
        let mut ask = redis::cmd("GET");
        ask.arg(self.key(&relay));
        let said: Result<Option<u32>, _> = self.store.query(&ask).await;
        let knows = said.is_ok_and(|said| said.is_some_and(|version| version >= HTTP_PROXY));
        if knows {
            self.known.send_modify(|known| {
                if known.len() >= MAX_KNOWN {
                    known.clear();
                }
                known.insert(relay);
            });
        }
        knows
    }
}

/// The device may have moved since the path was chosen, so whoever opens the
/// request asks again about the relay that it goes to.
impl Relays for Cluster {
    fn take_it(&self, node_id: &str, boot_id: &str) -> BoxFuture<'_, bool> {
        Box::pin(self.knows(process_name(node_id, boot_id)))
    }
}
