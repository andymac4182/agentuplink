//! The tenants this relay serves, kept up with what operators decide.

use std::{collections::HashMap, path::Path, sync::Arc, time::Duration};

use arc_swap::ArcSwap;
use axum::Router;
use tokio::{
    sync::{Notify, watch},
    time::Instant,
};
use tokio_util::{
    sync::{CancellationToken, DropGuard},
    task::TaskTracker,
};

use crate::{
    adapter::{Adapter, Opened},
    edge::Edge,
    grants::Grants,
    held,
    identity::Identity,
    passkeys::Passkeys,
    provider::Provider,
    routes,
    service::{Shared, until},
    settings::{HttpProxySettings, TenantSettings, read_json},
    store::{Directory, Store, StoreError, TenantEntry, TenantState},
    tenant::Tenant,
    tunnels::Tunnels,
};

/// How soon a change reaches a relay.
const FOLLOW: Duration = Duration::from_secs(2);
/// How soon the directory is read when a request names a tenant that is not
/// known.  Also the least time between two such reads, however many ask.
const LOOK: Duration = Duration::from_millis(200);
/// How long such a request waits for that.
const LOOK_WAIT: Duration = Duration::from_secs(1);
/// How soon a tenant that could not be opened is tried again.
const RETRY: Duration = Duration::from_secs(30);

/// A tenant that is served.
pub struct Open {
    pub tenant: Arc<Tenant>,
    pub router: Router,
    entry: TenantEntry,
    /// Cancelled with the tenant's connections.  Survives a change of
    /// settings that takes nothing from anyone.
    streams: CancellationToken,
    /// Cancelled when nothing of an earlier key is left.  Kept until the next
    /// key, so that other settings do not have every address read again.
    old_ended: CancellationToken,
    /// Ends the tenant's own work with it.
    _work: DropGuard,
}

/// By label.  `None` is a tenant that exists and is not served now.
type Tenants = HashMap<String, Option<Arc<Open>>>;

pub enum Found {
    Open(Arc<Open>),
    Closed,
    Unknown,
}

pub struct Registry {
    service: Arc<Shared>,
    root: Store,
    adapters: Vec<Arc<dyn Adapter>>,
    tenants: ArcSwap<Tenants>,
    /// A request named a tenant that is not known.
    asked: Notify,
    /// Changes each time the directory was looked at.
    looked: watch::Sender<()>,
    tasks: TaskTracker,
    stop: CancellationToken,
}

/// Everything a tenant is made of that can be wrong: its settings and the
/// files they name.
pub struct Parts {
    pub settings: TenantSettings,
    pub provider: Option<Provider>,
    pub adapter: Option<Arc<dyn Opened>>,
}

/// The adapter a tenant's settings name.
pub fn adapter_of<'a>(
    settings: &TenantSettings,
    adapters: &'a [Arc<dyn Adapter>],
) -> Result<Option<&'a dyn Adapter>, String> {
    let Some(wanted) = &settings.adapter else {
        return Ok(None);
    };
    adapters
        .iter()
        .find(|adapter| adapter.kind() == wanted.kind)
        .map(|adapter| Some(&**adapter))
        .ok_or_else(|| format!("this relay has no adapter {}", wanted.kind))
}

impl Parts {
    /// The settings that Redis holds, as this version reads them.
    pub fn stored(
        settings: &serde_json::Value,
        adapters: &[Arc<dyn Adapter>],
        secrets: &Path,
    ) -> Result<Self, String> {
        let settings: TenantSettings = read_json(settings.clone())
            .map_err(|error| format!("its settings cannot be read: {error}"))?;
        Self::read(settings, adapters, secrets)
    }

    pub fn read(
        mut settings: TenantSettings,
        adapters: &[Arc<dyn Adapter>],
        secrets: &Path,
    ) -> Result<Self, String> {
        settings.normalize()?;
        let provider = settings
            .provider
            .clone()
            .map(|provider| Provider::new(provider, secrets))
            .transpose()?;
        let adapter = match adapter_of(&settings, adapters)? {
            Some(adapter) => {
                let mut table = settings
                    .adapter
                    .as_ref()
                    .map(|adapter| adapter.table.clone())
                    .unwrap_or_default();
                adapter.check(&settings, &mut table)?;
                let opened = adapter.open(&settings, &table, secrets)?;
                if let Some(adapter) = &mut settings.adapter {
                    adapter.table = table;
                }
                Some(opened)
            }
            None => None,
        };
        Ok(Self {
            settings,
            provider,
            adapter,
        })
    }
}

impl Registry {
    pub fn new(
        service: Arc<Shared>,
        root: Store,
        adapters: Vec<Arc<dyn Adapter>>,
        tasks: TaskTracker,
        stop: CancellationToken,
    ) -> Self {
        Self {
            service,
            root,
            adapters,
            tenants: ArcSwap::from_pointee(Tenants::default()),
            asked: Notify::new(),
            looked: watch::Sender::new(()),
            tasks,
            stop,
        }
    }

    pub fn by_label(&self, label: &str) -> Found {
        match self.tenants.load().get(label) {
            Some(Some(open)) => Found::Open(open.clone()),
            Some(None) => Found::Closed,
            None => Found::Unknown,
        }
    }

    /// As [`Self::by_label`], but a tenant that is not known may be new: have
    /// the directory read first.
    pub async fn find(&self, label: &str) -> Found {
        let mut looked = self.looked.subscribe();
        let found = self.by_label(label);
        if !matches!(found, Found::Unknown) {
            return found;
        }
        self.asked.notify_one();
        // Without an answer from Redis it stays unknown.
        let _ = tokio::time::timeout(LOOK_WAIT, looked.changed()).await;
        self.by_label(label)
    }

    /// Read the directory and serve what it says.  Also the labels of tenants
    /// that should be open and are not, which the log gives the reasons of.
    pub async fn refresh(&self) -> Result<(u64, Vec<String>), StoreError> {
        let directory = self.root.directory().await?;
        let revision = directory.revision;
        Ok((revision, self.serve(directory)))
    }

    fn serve(&self, directory: Directory) -> Vec<String> {
        let before = self.tenants.load_full();
        let mut after = Tenants::default();
        let mut left_out = Vec::new();
        for (label, entry) in directory.tenants {
            let known = before.get(&label).cloned().flatten();
            let open = match entry.state {
                TenantState::Active => match known {
                    Some(known) if known.entry == entry => Some(known),
                    known => match self.open(entry, known.as_deref()) {
                        Ok(open) => Some(Arc::new(open)),
                        Err(error) => {
                            tracing::warn!("public: tenant {label} is not open: {error}");
                            left_out.push(label.clone());
                            None
                        }
                    },
                },
                TenantState::Suspended | TenantState::Removing => None,
            };
            after.insert(label, open);
        }
        let served = after.values().flatten().count();
        self.service.shares.divide_between(served);
        for old in before.values().flatten() {
            let goes_on = after
                .values()
                .flatten()
                .any(|new| new.entry.id == old.entry.id && !new.streams.is_cancelled());
            if !goes_on {
                old.streams.cancel();
            }
        }
        self.tenants.store(Arc::new(after));
        left_out
    }

    fn open(&self, entry: TenantEntry, known: Option<&Open>) -> Result<Open, String> {
        let service = self.service.clone();
        let Parts {
            settings,
            provider,
            adapter,
        } = Parts::stored(
            &entry.settings,
            &self.adapters,
            &service.config.secrets_dir(),
        )?;
        let keys = service
            .state
            .tenant(entry.id, settings.key_generation, entry.moved_key)
            .map_err(|error| error.to_string())?;
        let keys = Arc::new(keys);
        let store = self.root.of_tenant(entry.id);
        let grants = Grants::new(
            store.clone(),
            keys.clone(),
            service.config.origin(&settings.label),
            settings.session_days,
        );
        let identity = Identity::new(store.clone(), &settings, grants);
        let passkeys = settings
            .passkeys
            .map(|_| {
                let origin = service.config.origin(&settings.label);
                Passkeys::new(&origin, &settings.name, store.clone())
            })
            .transpose()?;
        // Whoever was let in under the old rules may not be under the new
        // ones, and an open connection does not ask again.
        let streams = match known {
            Some(known)
                if known.entry.id == entry.id
                    && known.entry.put_out == entry.put_out
                    && same_access(&known.tenant.settings, &settings) =>
            {
                known.streams.clone()
            }
            _ => {
                if let Some(known) = known {
                    known.streams.cancel();
                }
                CancellationToken::new()
            }
        };
        let http_proxy = match &settings.http_proxy {
            Some(HttpProxySettings::On(options)) => Some(options.clone()),
            Some(HttpProxySettings::Off) => None,
            None => adapter.as_ref().and_then(|adapter| adapter.http_proxy()),
        };
        let body_zstd = settings.http_body_zstd != Some(false);
        let tunnels = Tunnels::new(
            service.relay.clone(),
            entry.id,
            http_proxy,
            body_zstd,
            service.config.connect.is_some(),
        );
        let tunnels = Arc::new(tunnels);
        let work = self.stop.child_token();
        let tenant = Arc::new(Tenant {
            drains: held::Drains::new(work.clone(), self.tasks.clone()),
            origin: service.config.origin(&settings.label),
            id: entry.id,
            edge: Edge::new(
                tunnels.clone(),
                streams.clone(),
                &service.config.http_forward,
            ),
            tunnels,
            store,
            identity,
            provider,
            passkeys,
            keys,
            settings,
            service,
            adapter,
            streams: streams.clone(),
            owners: crate::tenant::Owners::default(),
        });
        let router = routes::router(&tenant)?;
        let old_ended = known
            .filter(|known| {
                known.entry.id == entry.id
                    && known.tenant.settings.key_generation == tenant.settings.key_generation
            })
            .map(|known| known.old_ended.clone())
            .unwrap_or_default();
        if !old_ended.is_cancelled() {
            let end = end_old(tenant.clone(), old_ended.clone());
            self.tasks.spawn(until(&work, end));
        }
        self.tasks
            .spawn(until(&work, held::keep_draining(tenant.clone())));
        Ok(Open {
            router,
            tenant,
            entry,
            streams,
            old_ended,
            _work: work.drop_guard(),
        })
    }

    /// Follow the directory until the relay stops.
    pub async fn follow(self: Arc<Self>, mut seen: Option<u64>, mut complete: bool) {
        let mut failing = false;
        let mut tried = Instant::now();
        loop {
            tokio::select! {
                () = tokio::time::sleep(FOLLOW) => {}
                () = async {
                    self.asked.notified().await;
                    tokio::time::sleep(LOOK).await;
                } => {}
            }
            let changed = match self.root.directory_revision().await {
                Ok(revision) => revision != seen || (!complete && tried.elapsed() >= RETRY),
                Err(error) => {
                    if !std::mem::replace(&mut failing, true) {
                        tracing::warn!("public: tenants: {error}");
                    }
                    self.looked.send_replace(());
                    continue;
                }
            };
            failing = false;
            if !changed {
                self.looked.send_replace(());
                continue;
            }
            tried = Instant::now();
            match self.refresh().await {
                Ok((revision, left_out)) => {
                    seen = Some(revision);
                    complete = left_out.is_empty();
                }
                Err(error) => tracing::warn!("public: tenants: {error}"),
            }
            self.looked.send_replace(());
        }
    }
}

fn same_access(one: &TenantSettings, other: &TenantSettings) -> bool {
    let provider = |settings: &TenantSettings| {
        let provider = settings.provider.as_ref()?;
        Some((provider.issuer.clone(), provider.trust_unverified_email))
    };
    one.access == other.access
        && one.adapter == other.adapter
        && one.passkeys == other.passkeys
        && one.managed_devices == other.managed_devices
        && one.key_generation == other.key_generation
        && provider(one) == provider(other)
}

/// End what earlier keys of the tenant made.  Nothing serves it any more.
async fn end_old(tenant: Arc<Tenant>, ended: CancellationToken) {
    let catalog = tenant.tunnels.catalog();
    let work = async {
        for address in catalog.public_address_records(tenant.id).await? {
            if address.generation < tenant.settings.key_generation {
                tenant.tunnels.revoke(address.device_id).await?;
            }
        }
        Ok::<_, tunnel_catalog::CatalogError>(())
    };
    match work.await {
        Ok(()) => ended.cancel(),
        Err(error) => {
            tracing::warn!("public: {}: old addresses: {error}", tenant.settings.label);
        }
    }
}
