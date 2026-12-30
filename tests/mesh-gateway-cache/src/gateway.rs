//! Gateway-owned identity, authorization, origin and object verification.
use crate::observations::Counters;
use bytes::Bytes;
use mesh_cache_distributed::{
    Hit, MemoryStore, Store,
    engine::{Engine, FillCoordinator, PeerBackend, ReplicaObjectMetadata},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{sync::watch, time::Instant};

pub(super) const OBJECT_TTL: Duration = Duration::from_secs(60);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct ObjectRef {
    tenant: String,
    scope: String,
    name: String,
    version: u64,
}

impl ObjectRef {
    pub(super) fn new(tenant: &str, name: impl Into<String>, version: u64) -> Self {
        Self {
            tenant: tenant.to_owned(),
            scope: "objects".to_owned(),
            name: name.into(),
            version,
        }
    }

    pub(super) fn key(&self) -> Bytes {
        let mut key =
            Vec::with_capacity(32 + self.tenant.len() + self.scope.len() + self.name.len());
        for part in [
            self.tenant.as_bytes(),
            self.scope.as_bytes(),
            self.name.as_bytes(),
        ] {
            key.extend_from_slice(&(part.len() as u32).to_be_bytes());
            key.extend_from_slice(part);
        }
        key.extend_from_slice(&self.version.to_be_bytes());
        Bytes::from(key)
    }
}

#[derive(Clone)]
pub(super) struct Identity {
    tenant: String,
    principal: String,
}

pub(super) fn reader_a() -> Identity {
    Identity {
        tenant: "tenant-a".to_owned(),
        principal: "reader-a".to_owned(),
    }
}

pub(super) fn reader_b() -> Identity {
    Identity {
        tenant: "tenant-b".to_owned(),
        principal: "reader-b".to_owned(),
    }
}

pub(super) fn object(tenant: &str, index: u64) -> ObjectRef {
    ObjectRef::new(tenant, format!("object-{index}"), 1)
}

pub(super) fn value_for(seed: u64, tenant: &str, index: u64) -> Bytes {
    format!("synthetic-object/v1/{seed}/{tenant}/{index}").into()
}

#[derive(Clone)]
pub(super) struct Manifest {
    expected: Bytes,
    metadata: ReplicaObjectMetadata,
}

struct AuthorizedObject {
    key: Bytes,
    manifest: Manifest,
}

pub(super) struct GatewayStore {
    inner: MemoryStore,
    counters: Arc<Counters>,
    pub(super) online: AtomicBool,
    reads_enabled: watch::Sender<bool>,
}

/// Holding this guard keeps the elected owner's origin read pending. Unblock
/// it only after the other engine actually acquired a follower role.
pub(super) struct ReadPause<'a>(&'a watch::Sender<bool>);

impl Drop for ReadPause<'_> {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

impl GatewayStore {
    pub(super) fn pause_reads(&self) -> ReadPause<'_> {
        self.reads_enabled.send_replace(false);
        ReadPause(&self.reads_enabled)
    }

    fn new(counters: Arc<Counters>) -> Result<Self, ()> {
        Ok(Self {
            inner: MemoryStore::new(32, 256, 1 << 20).map_err(|_| ())?,
            counters,
            online: AtomicBool::new(true),
            reads_enabled: watch::channel(true).0,
        })
    }

    async fn seed(&self, key: &[u8], value: &[u8]) -> Result<(), ()> {
        self.inner.put(key, value, OBJECT_TTL).await.map_err(|_| ())
    }
}

impl Store for GatewayStore {
    type Error = io::Error;
    const COMPACT_HITS: bool = true;

    async fn get(&self, key: &[u8]) -> Result<Option<Hit>, Self::Error> {
        self.counters.origin_reads.fetch_add(1, Ordering::Relaxed);
        if !*self.reads_enabled.borrow() {
            self.reads_enabled
                .subscribe()
                .wait_for(|ready| *ready)
                .await
                .map_err(|_| io::Error::other("origin read gate closed"))?;
        }
        if !self.online.load(Ordering::Acquire) {
            self.counters
                .origin_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::other("synthetic origin unavailable"));
        }
        self.inner.get(key).await.map_err(io::Error::other)
    }

    async fn put(&self, key: &[u8], value: &[u8], ttl: Duration) -> Result<(), Self::Error> {
        if !self.online.load(Ordering::Acquire) {
            return Err(io::Error::other("synthetic origin unavailable"));
        }
        self.inner
            .put(key, value, ttl)
            .await
            .map_err(io::Error::other)?;
        self.counters.origin_writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn invalidate(&self, key: &[u8]) -> Result<(), Self::Error> {
        if !self.online.load(Ordering::Acquire) {
            return Err(io::Error::other("synthetic origin unavailable"));
        }
        self.inner.invalidate(key).await.map_err(io::Error::other)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum GatewayError {
    Denied,
    Missing,
    Rejected,
    Unavailable,
}

pub(super) struct GatewayAuthority {
    pub(super) origin: Arc<GatewayStore>,
    counters: Arc<Counters>,
    identities: BTreeSet<(String, String)>,
    manifests: BTreeMap<ObjectRef, Manifest>,
}

impl GatewayAuthority {
    pub(super) async fn synthetic(
        seed: u64,
        object_count: u64,
        counters: Arc<Counters>,
    ) -> Result<Arc<Self>, ()> {
        let origin = Arc::new(GatewayStore::new(Arc::clone(&counters))?);
        let mut manifests = BTreeMap::new();
        for tenant in ["tenant-a", "tenant-b"] {
            for index in 0..object_count {
                let object = object(tenant, index);
                let expected = value_for(seed, tenant, index);
                origin.seed(&object.key(), &expected).await?;
                manifests.insert(
                    object,
                    Manifest {
                        metadata: ReplicaObjectMetadata::from_value(&expected),
                        expected,
                    },
                );
            }
        }
        let identities = BTreeSet::from([
            ("tenant-a".to_owned(), "reader-a".to_owned()),
            ("tenant-b".to_owned(), "reader-b".to_owned()),
        ]);
        Ok(Arc::new(Self {
            origin,
            counters,
            identities,
            manifests,
        }))
    }

    fn authorize_scope(&self, identity: &Identity, object: &ObjectRef) -> Result<(), GatewayError> {
        self.counters
            .authorization_checks
            .fetch_add(1, Ordering::Relaxed);
        let allowed = identity.tenant == object.tenant
            && object.scope == "objects"
            && self
                .identities
                .contains(&(identity.tenant.clone(), identity.principal.clone()));
        if allowed {
            Ok(())
        } else {
            self.counters
                .authorization_denials
                .fetch_add(1, Ordering::Relaxed);
            Err(GatewayError::Denied)
        }
    }

    fn authorize(
        &self,
        identity: &Identity,
        object: &ObjectRef,
    ) -> Result<AuthorizedObject, GatewayError> {
        self.authorize_scope(identity, object)?;
        let manifest = self
            .manifests
            .get(object)
            .cloned()
            .ok_or(GatewayError::Missing)?;
        Ok(AuthorizedObject {
            key: object.key(),
            manifest,
        })
    }

    fn verify_application(&self, manifest: &Manifest, hit: &Hit) -> Result<Bytes, GatewayError> {
        self.counters
            .app_verifications
            .fetch_add(1, Ordering::Relaxed);
        if hit.expires_at <= Instant::now()
            || !manifest.metadata.matches(&hit.value)
            || hit.value != manifest.expected
        {
            return Err(GatewayError::Rejected);
        }
        Ok(hit.value.clone())
    }

    pub(super) async fn read_direct(
        &self,
        identity: &Identity,
        object: &ObjectRef,
    ) -> Result<Bytes, GatewayError> {
        self.read_from_store(identity, object, self.origin.as_ref())
            .await
    }

    async fn read_from_store<S: Store>(
        &self,
        identity: &Identity,
        object: &ObjectRef,
        store: &S,
    ) -> Result<Bytes, GatewayError> {
        let authorized = self.authorize(identity, object)?;
        let hit = store
            .get(&authorized.key)
            .await
            .map_err(|_| GatewayError::Unavailable)?
            .ok_or(GatewayError::Missing)?;
        self.verify_application(&authorized.manifest, &hit)
    }

    pub(super) async fn read_engine<M, D, P, C>(
        &self,
        identity: &Identity,
        object: &ObjectRef,
        engine: &Engine<M, D, Arc<GatewayStore>, P, C>,
    ) -> Result<Bytes, GatewayError>
    where
        M: Store,
        D: Store,
        P: PeerBackend,
        C: FillCoordinator,
    {
        let authorized = self.authorize(identity, object)?;
        let metadata = authorized.manifest.metadata;
        let counters = Arc::clone(&self.counters);
        let hit = engine
            .get_verified_with_metadata(&authorized.key, metadata, move |value| {
                counters.mesh_verifications.fetch_add(1, Ordering::Relaxed);
                metadata.matches(value)
            })
            .await
            .map_err(|_| GatewayError::Unavailable)?
            .ok_or(GatewayError::Missing)?;
        self.verify_application(&authorized.manifest, &hit)
    }

    pub(super) async fn write_authorized(
        &self,
        identity: &Identity,
        object: &ObjectRef,
        value: Bytes,
    ) -> Result<Manifest, GatewayError> {
        self.authorize_scope(identity, object)?;
        self.origin
            .put(&object.key(), &value, OBJECT_TTL)
            .await
            .map_err(|_| GatewayError::Unavailable)?;
        Ok(Manifest {
            metadata: ReplicaObjectMetadata::from_value(&value),
            expected: value,
        })
    }

    pub(super) async fn read_written(
        &self,
        identity: &Identity,
        object: &ObjectRef,
        manifest: &Manifest,
    ) -> Result<Bytes, GatewayError> {
        self.authorize_scope(identity, object)?;
        let hit = self
            .origin
            .get(&object.key())
            .await
            .map_err(|_| GatewayError::Unavailable)?
            .ok_or(GatewayError::Missing)?;
        self.verify_application(manifest, &hit)
    }
}

pub(super) struct OptInGatewayRoute<S: Store> {
    enabled: bool,
    cache: S,
}

impl<S: Store> OptInGatewayRoute<S> {
    pub(super) fn enabled(cache: S) -> Self {
        Self {
            enabled: true,
            cache,
        }
    }

    pub(super) fn disable(&mut self) {
        self.enabled = false;
    }

    pub(super) async fn read(
        &self,
        authority: &GatewayAuthority,
        identity: &Identity,
        object: &ObjectRef,
    ) -> Result<Bytes, GatewayError> {
        if self.enabled {
            authority
                .read_from_store(identity, object, &self.cache)
                .await
        } else {
            authority.read_direct(identity, object).await
        }
    }
}
