//! The tenants this relay serves, kept up with what operators decide.

use std::{collections::HashMap, path::Path, sync::Arc, time::Duration};

use axum::Router;
use t3_connect_store::{Directory, Store, StoreError, TenantEntry, TenantState};
use tokio::{sync::watch, time::Instant};
use tokio_util::{
    sync::{CancellationToken, DropGuard},
    task::TaskTracker,
};

use crate::{
    api::{self, App, tag_of},
    clerk::Clerk,
    edge::Edge,
    grants::Grants,
    hooks,
    identity::Identity,
    passkeys::Passkeys,
    provider::Provider,
    service::{Shared, until},
    tenant::TenantSettings,
    tunnels::Tunnels,
};

/// How soon a change reaches a relay.
const FOLLOW: Duration = Duration::from_secs(2);
/// How soon a tenant that could not be opened is tried again.
const RETRY: Duration = Duration::from_secs(30);
/// How often tunnels that wait to be revoked are looked for.
const UPKEEP: Duration = Duration::from_secs(60);

/// A tenant that is served.
pub(crate) struct Open {
    pub(crate) app: Arc<App>,
    pub(crate) api: Router,
    entry: TenantEntry,
    /// Cancelled with the tenant's connections.  Survives a change of
    /// settings that takes nothing from anyone.
    streams: CancellationToken,
    /// Ends the tenant's own work with it.
    _work: DropGuard,
}

#[derive(Default)]
pub(crate) struct Tenants {
    /// `None` is a tenant that exists and is not served now.
    by_label: HashMap<String, Option<Arc<Open>>>,
    by_tag: HashMap<String, Arc<Open>>,
}

pub(crate) enum Found {
    Open(Arc<Open>),
    Closed,
    Unknown,
}

pub(crate) struct Registry {
    service: Arc<Shared>,
    root: Store,
    tenants: watch::Sender<Arc<Tenants>>,
    tasks: TaskTracker,
    stop: CancellationToken,
}

/// Everything a tenant is made of that can be wrong: its settings and the
/// files they name.
pub(crate) struct Parts {
    pub(crate) settings: TenantSettings,
    pub(crate) provider: Option<Provider>,
    pub(crate) clerk: Option<Clerk>,
}

impl Parts {
    pub(crate) fn read(settings: TenantSettings, secrets: &Path) -> Result<Self, String> {
        let provider = settings
            .provider
            .clone()
            .map(|provider| Provider::new(provider, secrets))
            .transpose()?;
        let clerk = settings
            .clerk
            .clone()
            .map(|clerk| Clerk::new(clerk, secrets))
            .transpose()?;
        Ok(Self {
            settings,
            provider,
            clerk,
        })
    }
}

impl Registry {
    pub(crate) fn new(
        service: Arc<Shared>,
        root: Store,
        tasks: TaskTracker,
        stop: CancellationToken,
    ) -> Self {
        Self {
            service,
            root,
            tenants: watch::Sender::new(Arc::default()),
            tasks,
            stop,
        }
    }

    pub(crate) fn by_label(&self, label: &str) -> Found {
        match self.tenants.borrow().by_label.get(label) {
            Some(Some(open)) => Found::Open(open.clone()),
            Some(None) => Found::Closed,
            None => Found::Unknown,
        }
    }

    pub(crate) fn by_tag(&self, tag: &str) -> Option<Arc<Open>> {
        self.tenants.borrow().by_tag.get(tag).cloned()
    }

    /// Read the directory and serve what it says.  Whether every tenant that
    /// should be open is.
    pub(crate) async fn refresh(&self) -> Result<(u64, bool), StoreError> {
        let directory = self.root.directory().await?;
        let revision = directory.revision;
        Ok((revision, self.serve(directory)))
    }

    fn serve(&self, directory: Directory) -> bool {
        let before = self.tenants.borrow().clone();
        let mut after = Tenants::default();
        let mut complete = true;
        for (label, entry) in directory.tenants {
            let known = before.by_label.get(&label).cloned().flatten();
            let open = match entry.state {
                TenantState::Active => match known {
                    Some(known) if known.entry == entry => Some(known),
                    known => match self.open(entry, known.as_deref()) {
                        Ok(open) => Some(Arc::new(open)),
                        Err(error) => {
                            tracing::warn!("t3-connect: tenant {label} is not open: {error}");
                            complete = false;
                            None
                        }
                    },
                },
                TenantState::Suspended | TenantState::Removing => None,
            };
            if let Some(open) = &open {
                after.by_tag.insert(tag_of(open.app.tenant), open.clone());
            }
            after.by_label.insert(label, open);
        }
        self.service.shares.divide_between(after.by_tag.len());
        for old in before.by_tag.values() {
            let goes_on = after
                .by_tag
                .get(&tag_of(old.app.tenant))
                .is_some_and(|new| new.entry.id == old.entry.id && !new.streams.is_cancelled());
            if !goes_on {
                old.streams.cancel();
            }
        }
        self.tenants.send_replace(Arc::new(after));
        complete
    }

    fn open(&self, entry: TenantEntry, known: Option<&Open>) -> Result<Open, String> {
        let mut settings: TenantSettings = serde_json::from_value(entry.settings.clone())
            .map_err(|error| format!("its settings cannot be read: {error}"))?;
        settings.normalize()?;
        let service = self.service.clone();
        let Parts {
            settings,
            provider,
            clerk,
        } = Parts::read(settings, &service.config.secrets_dir())?;
        let keys = service
            .state
            .tenant(entry.id, settings.key_generation)
            .map_err(|error| error.to_string())?;
        let keys = Arc::new(keys);
        let store = self.root.of_tenant(entry.id);
        let grants = Grants::new(
            store.clone(),
            keys.clone(),
            service.config.origin(&settings.label),
            settings.session_days,
        );
        let identity = Identity::new(store.clone(), &settings, grants, clerk);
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
                    && same_access(&known.app.settings, &settings) =>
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
        let tunnels = Arc::new(Tunnels::new(service.relay.clone(), entry.id));
        let app = Arc::new(App {
            origin: service.config.origin(&settings.label),
            tenant: entry.id,
            edge: Edge::new(tunnels.clone(), streams.clone()),
            tunnels,
            teardown: tokio::sync::Notify::new(),
            store,
            identity,
            provider,
            passkeys,
            keys,
            settings,
            service,
        });
        let work = self.stop.child_token();
        self.tasks.spawn(until(&work, upkeep(app.clone())));
        self.tasks
            .spawn(until(&work, hooks::keep_draining(app.clone())));
        Ok(Open {
            api: api::router(app.clone()),
            app,
            entry,
            streams,
            _work: work.drop_guard(),
        })
    }

    /// Follow the directory until the relay stops.
    pub(crate) async fn follow(self: Arc<Self>, mut seen: Option<u64>, mut complete: bool) {
        let mut failing = false;
        let mut tried = Instant::now();
        loop {
            tokio::time::sleep(FOLLOW).await;
            let changed = match self.root.directory_revision().await {
                Ok(revision) => revision != seen || (!complete && tried.elapsed() >= RETRY),
                Err(error) => {
                    if !std::mem::replace(&mut failing, true) {
                        tracing::warn!("t3-connect: tenants: {error}");
                    }
                    continue;
                }
            };
            failing = false;
            if !changed {
                continue;
            }
            tried = Instant::now();
            match self.refresh().await {
                Ok((revision, all)) => {
                    seen = Some(revision);
                    complete = all;
                }
                Err(error) => tracing::warn!("t3-connect: tenants: {error}"),
            }
        }
    }
}

fn same_access(one: &TenantSettings, other: &TenantSettings) -> bool {
    let provider = |settings: &TenantSettings| {
        let provider = settings.provider.as_ref()?;
        Some((provider.issuer.clone(), provider.trust_unverified_email))
    };
    one.access == other.access
        && one.clerk == other.clerk
        && one.passkeys == other.passkeys
        && one.key_generation == other.key_generation
        && provider(one) == provider(other)
}

/// Finish what a request left for later, and what an earlier process left.
async fn upkeep(app: Arc<App>) {
    loop {
        match app.store.teardowns().await {
            Ok(tunnels) => {
                for tunnel_id in tunnels {
                    let done = match app.tunnels.revoke(tunnel_id).await {
                        Ok(()) => app.store.teardown_done(tunnel_id).await.is_ok(),
                        Err(_) => false,
                    };
                    if !done {
                        tracing::warn!("t3-connect: tunnel {tunnel_id} is not revoked yet");
                    }
                }
            }
            Err(error) => tracing::warn!("t3-connect: upkeep: {error}"),
        }
        tokio::select! {
            () = app.teardown.notified() => {}
            () = tokio::time::sleep(UPKEEP) => {}
        }
    }
}
