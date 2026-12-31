//! A bounded process-local cache with no optional storage or Redis features.

use meshmallow_cache_distributed::{MemoryStore, Store};
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cache = MemoryStore::new(64, 8, 64 * 1024)?;
    let key = b"tenant-demo/preview-v1";
    let deadline = Instant::now() + Duration::from_millis(250);

    timeout_at(
        deadline,
        cache.put(key, b"synthetic preview", Duration::from_secs(30)),
    )
    .await??;
    let hit = timeout_at(deadline, cache.get(key))
        .await??
        .expect("cache entry is present");
    assert_eq!(hit.value.as_ref(), b"synthetic preview");
    cache.invalidate(key).await?;

    println!("minimal cache: hit=synthetic preview, invalidated=true");
    Ok(())
}
