//! Compose an in-memory front with the optional disk store and shared admission.

use mesh_cache::admission::TierBudget;
use meshmallow_cache_distributed::{
    MemoryStore, Store,
    disk::{DiskError, DiskStore, DiskStoreConfig},
    layers::{Layered, Limits},
};
use std::{
    error::Error,
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{Instant, timeout_at};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, std::io::Error> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("mesh-cache-example-{}-{stamp}", std::process::id()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct SharedDisk {
    store: Arc<DiskStore>,
    reads: Arc<AtomicUsize>,
}

impl Store for SharedDisk {
    type Error = DiskError;
    const COMPACT_HITS: bool = <DiskStore as Store>::COMPACT_HITS;

    async fn get(
        &self,
        key: &[u8],
    ) -> Result<Option<meshmallow_cache_distributed::Hit>, Self::Error> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.store.get(key).await
    }

    async fn put(&self, key: &[u8], value: &[u8], ttl: Duration) -> Result<(), Self::Error> {
        self.store.put(key, value, ttl).await
    }

    async fn invalidate(&self, key: &[u8]) -> Result<(), Self::Error> {
        self.store.invalidate(key).await
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let scratch = Scratch::new()?;
    let shared_memory = Arc::new(TierBudget::new(1024 * 1024, 128));
    let disk_budget = Arc::new(TierBudget::new(4 * 1024 * 1024, 128));
    let disk = Arc::new(
        DiskStore::open(DiskStoreConfig::new(
            scratch.0.clone(),
            disk_budget,
            shared_memory.clone(),
        ))
        .await?,
    );
    let disk_reads = Arc::new(AtomicUsize::new(0));
    let local = MemoryStore::with_admission(64, 16, 64 * 1024, shared_memory)?;
    let cache = Layered::new(
        local,
        SharedDisk {
            store: Arc::clone(&disk),
            reads: Arc::clone(&disk_reads),
        },
        Limits::default(),
    )?;

    let operation = async {
        let key = b"tenant-demo/immutable-preview-v1";
        let deadline = Instant::now() + Duration::from_secs(2);
        timeout_at(
            deadline,
            cache.put(key, b"synthetic disk value", Duration::from_secs(30)),
        )
        .await??;
        let first = timeout_at(deadline, cache.get(key))
            .await??
            .expect("disk entry is present");
        assert_eq!(first.value.as_ref(), b"synthetic disk value");
        let _warm = timeout_at(deadline, cache.get(key)).await??;
        assert_eq!(
            disk_reads.load(Ordering::Relaxed),
            1,
            "the second read is local"
        );

        cache.invalidate_local(key);
        let reopened = timeout_at(deadline, cache.get(key))
            .await??
            .expect("disk entry remains");
        assert_eq!(reopened.value.as_ref(), b"synthetic disk value");
        assert_eq!(
            disk_reads.load(Ordering::Relaxed),
            2,
            "the cold front reads disk"
        );
        Ok::<(), Box<dyn Error + Send + Sync>>(())
    }
    .await;

    drop(cache);
    let disk = Arc::try_unwrap(disk)
        .map_err(|_| std::io::Error::other("layered cache retained the disk handle"))?;
    disk.close().await?;
    operation?;

    println!("disk tier: disk_reads=2 shared_memory_admission=true closed=true");
    Ok(())
}
