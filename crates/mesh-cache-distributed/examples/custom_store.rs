//! Add a read counter to any byte store and share it between two fronts.
use meshmallow_cache_distributed::{
    Hit, MemoryStore, Store,
    layers::{Layered, Limits},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

struct Counted<S> {
    store: S,
    reads: AtomicUsize,
}

impl<S: Store> Store for Counted<S> {
    type Error = S::Error;
    // This adapter passes the original value through unchanged.
    const COMPACT_HITS: bool = S::COMPACT_HITS;

    async fn get(&self, key: &[u8]) -> Result<Option<Hit>, Self::Error> {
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
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let backing = Arc::new(Counted {
        store: MemoryStore::new(128, 16, 64 * 1024)?,
        reads: AtomicUsize::new(0),
    });
    let limits = Limits {
        max_age: Duration::from_secs(30),
        ..Limits::default()
    };
    let writer = Layered::new(MemoryStore::new(64, 8, 16 * 1024)?, backing.clone(), limits)?;
    let reader = Layered::new(MemoryStore::new(64, 8, 16 * 1024)?, backing.clone(), limits)?;
    let key = b"project-a\0preview/12";
    writer.put(key, b"first", Duration::from_secs(60)).await?;
    for _ in 0..100 {
        assert_eq!(reader.get(key).await?.unwrap().value, "first");
    }
    assert_eq!(backing.reads.load(Ordering::Relaxed), 1);
    writer.invalidate(key).await?;
    // Deliver the same event in the other process after the remote mutation.
    reader.invalidate_local(key);
    assert!(reader.get(key).await?.is_none());
    assert_eq!(backing.reads.load(Ordering::Relaxed), 2);
    Ok(())
}
