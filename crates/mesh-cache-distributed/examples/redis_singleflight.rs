//! Coordinate synthetic fills across two independent Redis connections.

use bytes::Bytes;
use mesh_coordination::{
    AcquireOutcome, BackendError, BackendErrorKind, BackendFuture, BackendOperation,
    HolderAdvertisement, Lease, LeaseBackend, LeaseKey, LeaseToken, MutationOutcome,
    OperationCertainty, PublishedOutcome, PublishedValue, Singleflight, SingleflightConfig,
    SingleflightError, redis::RedisBackend,
};
use meshmallow_cache_distributed::{MemoryStore, Store};
use redis_transport::{SharedConfig, share_verified};
use std::{
    error::Error,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::TcpStream,
    sync::{Barrier, oneshot},
    time::{sleep, timeout},
};

struct UnknownAfterComplete {
    inner: RedisBackend,
    fail_once: AtomicBool,
}

impl LeaseBackend for UnknownAfterComplete {
    fn acquire<'a>(
        &'a self,
        key: &'a LeaseKey,
        token: LeaseToken,
        ttl: Duration,
    ) -> BackendFuture<'a, AcquireOutcome> {
        self.inner.acquire(key, token, ttl)
    }

    fn renew<'a>(&'a self, lease: &'a Lease, ttl: Duration) -> BackendFuture<'a, MutationOutcome> {
        self.inner.renew(lease, ttl)
    }

    fn publish<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        self.inner.publish(lease, outcome, ttl)
    }

    fn complete<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        let inner = &self.inner;
        let fail_once = &self.fail_once;
        Box::pin(async move {
            let completed = inner.complete(lease, outcome, ttl).await?;
            if completed == MutationOutcome::Applied && fail_once.swap(false, Ordering::AcqRel) {
                Err(BackendError::new(
                    BackendOperation::Complete,
                    OperationCertainty::Unknown,
                    BackendErrorKind::Unavailable,
                ))
            } else {
                Ok(completed)
            }
        })
    }

    fn holder_advertisement<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<HolderAdvertisement>> {
        self.inner.holder_advertisement(key)
    }

    fn read_published<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<PublishedValue>> {
        self.inner.read_published(key)
    }

    fn release<'a>(&'a self, lease: &'a Lease) -> BackendFuture<'a, MutationOutcome> {
        self.inner.release(lease)
    }
}

async fn backend(address: SocketAddr) -> Result<RedisBackend, Box<dyn Error + Send + Sync>> {
    if !address.ip().is_loopback() {
        return Err("use a disposable loopback Redis for this example".into());
    }
    let socket = timeout(Duration::from_secs(1), TcpStream::connect(address)).await??;
    socket.set_nodelay(true)?;
    Ok(RedisBackend::new(share_verified(
        socket,
        SharedConfig::default(),
    )))
}

fn config() -> SingleflightConfig {
    SingleflightConfig {
        lease_ttl: Duration::from_secs(2),
        renew_interval: Duration::from_millis(500),
        publication_ttl: Duration::from_secs(20),
        backend_timeout: Duration::from_millis(250),
        origin_timeout: Duration::from_secs(1),
        poll_interval: Duration::from_millis(10),
        max_active_origins: 4,
    }
}

fn key(namespace: &str, name: &str) -> Result<LeaseKey, mesh_coordination::LeaseKeyError> {
    LeaseKey::new(namespace, name)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let address: SocketAddr = std::env::var("REDIS_TWIN_TEST_ADDRESS")?.parse()?;
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let namespace = format!("mesh-example-{}-{stamp}", std::process::id());
    let config = config();

    // These coordinators own different TCP connections to the same disposable Redis.
    let first = Arc::new(Singleflight::new(
        Arc::new(backend(address).await?),
        config.clone(),
    )?);
    let second = Arc::new(Singleflight::new(
        Arc::new(backend(address).await?),
        config.clone(),
    )?);
    let fill_key = key(&namespace, "shared-fill")?;
    let cache_key = format!("{namespace}/shared-fill").into_bytes();
    let first_cache = Arc::new(MemoryStore::new(64, 8, 64 * 1024)?);
    let second_cache = Arc::new(MemoryStore::new(64, 8, 64 * 1024)?);
    let origin_calls = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(100));
    let mut readers = Vec::with_capacity(100);

    for index in 0..100 {
        let coordinator = if index % 2 == 0 {
            Arc::clone(&first)
        } else {
            Arc::clone(&second)
        };
        let barrier = Arc::clone(&barrier);
        let origin_calls = Arc::clone(&origin_calls);
        let fill_key = fill_key.clone();
        let cache_key = cache_key.clone();
        let cache = if index % 2 == 0 {
            Arc::clone(&first_cache)
        } else {
            Arc::clone(&second_cache)
        };
        readers.push(tokio::spawn(async move {
            barrier.wait().await;
            let value = timeout(Duration::from_secs(10), async {
                let value = match cache.get(&cache_key).await? {
                    Some(hit) => hit.value,
                    None => {
                        let result = coordinator
                            .run(fill_key, move || async move {
                                origin_calls.fetch_add(1, Ordering::Relaxed);
                                sleep(Duration::from_millis(40)).await;
                                PublishedOutcome::Success(Bytes::from_static(
                                    b"synthetic shared value",
                                ))
                            })
                            .await?;
                        let value = result.outcome.payload().clone();
                        cache
                            .put(&cache_key, &value, Duration::from_secs(30))
                            .await?;
                        value
                    }
                };
                Ok::<_, Box<dyn Error + Send + Sync>>(value)
            })
            .await??;
            Ok::<_, Box<dyn Error + Send + Sync>>(value)
        }));
    }

    for reader in readers {
        let result = timeout(Duration::from_secs(11), reader).await?;
        assert_eq!(result??.as_ref(), b"synthetic shared value");
    }
    assert_eq!(origin_calls.load(Ordering::Relaxed), 1);

    // Cancelling a waiting caller does not cancel the lease owner's bounded fill.
    let cancel_key = key(&namespace, "cancelled-follower")?;
    let (started_tx, started_rx) = oneshot::channel();
    let owner_calls = Arc::new(AtomicUsize::new(0));
    let owner = Arc::clone(&first);
    let owner_key = cancel_key.clone();
    let owner_count = Arc::clone(&owner_calls);
    let owner_task = tokio::spawn(async move {
        owner
            .run(owner_key, move || async move {
                owner_count.fetch_add(1, Ordering::Relaxed);
                let _ = started_tx.send(());
                sleep(Duration::from_millis(150)).await;
                PublishedOutcome::Success(Bytes::from_static(b"owner finished"))
            })
            .await
    });
    timeout(Duration::from_secs(2), started_rx).await??;
    let follower_calls = Arc::new(AtomicUsize::new(0));
    let follower_count = Arc::clone(&follower_calls);
    let follower_key = cancel_key.clone();
    let cancelled = timeout(
        Duration::from_millis(25),
        second.run(follower_key, move || async move {
            follower_count.fetch_add(1, Ordering::Relaxed);
            PublishedOutcome::Success(Bytes::from_static(b"unexpected follower fill"))
        }),
    )
    .await;
    assert!(cancelled.is_err(), "the follower deadline cancels its wait");
    let owner_result = timeout(Duration::from_secs(3), owner_task).await?;
    owner_result??;
    assert_eq!(owner_calls.load(Ordering::Relaxed), 1);
    assert_eq!(follower_calls.load(Ordering::Relaxed), 0);

    // The fault backend commits once, then deliberately loses the reply.
    // A later lookup reconciles the publication without invoking the origin again.
    let fault_backend = Arc::new(UnknownAfterComplete {
        inner: backend(address).await?,
        fail_once: AtomicBool::new(true),
    });
    let faulted = Singleflight::new(fault_backend, config)?;
    let uncertain_key = key(&namespace, "uncertain-complete")?;
    let uncertain_origin_calls = Arc::new(AtomicUsize::new(0));
    let uncertain_count = Arc::clone(&uncertain_origin_calls);
    let uncertain_result = timeout(
        Duration::from_secs(3),
        faulted.run(uncertain_key.clone(), move || async move {
            uncertain_count.fetch_add(1, Ordering::Relaxed);
            PublishedOutcome::Success(Bytes::from_static(b"committed before reply loss"))
        }),
    )
    .await?;
    let error = uncertain_result.expect_err("the synthetic post-commit reply loss is unknown");
    let SingleflightError::Backend(error) = error else {
        return Err(std::io::Error::other("expected a typed backend uncertainty").into());
    };
    assert_eq!(error.operation, BackendOperation::Complete);
    assert_eq!(error.certainty, OperationCertainty::Unknown);

    let replay_calls = Arc::new(AtomicUsize::new(0));
    let replay_count = Arc::clone(&replay_calls);
    let reconciled = timeout(
        Duration::from_secs(3),
        faulted.run(uncertain_key, move || async move {
            replay_count.fetch_add(1, Ordering::Relaxed);
            PublishedOutcome::Success(Bytes::from_static(b"must not be recomputed"))
        }),
    )
    .await??;
    assert_eq!(
        reconciled.outcome.payload().as_ref(),
        b"committed before reply loss"
    );
    assert_eq!(uncertain_origin_calls.load(Ordering::Relaxed), 1);
    assert_eq!(replay_calls.load(Ordering::Relaxed), 0);

    println!("coordinated fill: clients=100 origin_fills=1");
    println!("local cache fronts: instances=2 each=memory-only");
    println!("cancellation: follower_cancelled=true owner_completed=true");
    println!("uncertainty: complete=unknown reconciled=true origin_replays=0");
    Ok(())
}
