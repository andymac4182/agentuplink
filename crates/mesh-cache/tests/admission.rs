use meshmallow_cache::admission::TierBudget;
#[cfg(feature = "store")]
use meshmallow_cache::{memory::MemoryStore, store::Store};
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicUsize, Ordering},
};
#[cfg(feature = "store")]
use std::time::Duration;
#[cfg(feature = "store")]
use tokio::time::{Instant, advance};

#[tokio::test]
async fn cancellation_releases_shared_bytes_and_entries() {
    let budget = Arc::new(TierBudget::new(32, 1));
    let task_budget = Arc::clone(&budget);
    let task = tokio::spawn(async move {
        let _reservation = task_budget.try_admit(17).unwrap();
        std::future::pending::<()>().await;
    });
    tokio::task::yield_now().await;
    assert_eq!(budget.available_bytes(), 15);
    assert_eq!(budget.available_entries(), 0);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(budget.available_bytes(), 32);
    assert_eq!(budget.available_entries(), 1);
}

#[test]
fn stale_free_observation_cannot_drop_a_concurrent_committed_reservation() {
    let free = Arc::new(AtomicUsize::new(100));
    let calls = Arc::new(AtomicUsize::new(0));
    let sampled = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    let source_free = Arc::clone(&free);
    let source_calls = Arc::clone(&calls);
    let source_sampled = Arc::clone(&sampled);
    let source_resume = Arc::clone(&resume);
    let budget = Arc::new(TierBudget::with_headroom_probe(100, 2, 40, move || {
        let invocation = source_calls.fetch_add(1, Ordering::AcqRel);
        let observed = source_free.load(Ordering::Acquire);
        if invocation == 1 {
            // Hold the second caller after it has sampled old free space.
            source_sampled.wait();
            source_resume.wait();
        }
        Some(observed)
    }));

    let mut committed = budget.try_admit(60).unwrap();
    let racing_budget = Arc::clone(&budget);
    let racing = std::thread::spawn(move || racing_budget.try_admit(1));
    sampled.wait();
    // The first reservation becomes a real disk allocation while the second
    // caller is paused with a stale (100 byte) free-space observation.
    free.store(40, Ordering::Release);
    committed.commit();
    resume.wait();

    assert!(racing.join().unwrap().is_none());
    drop(committed);
    assert_eq!(budget.available_bytes(), 100);
    assert_eq!(budget.available_entries(), 2);
}

#[tokio::test]
#[cfg(feature = "store")]
async fn admitted_memory_store_shares_global_byte_and_entry_limits() {
    let budget = Arc::new(TierBudget::new(8, 1));
    let store = MemoryStore::with_admission(1, 4, 64, Arc::clone(&budget)).unwrap();
    store
        .put(b"key", b"value", Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(budget.available_bytes(), 0);
    assert_eq!(budget.available_entries(), 0);
    assert!(matches!(
        store.put(b"other", b"x", Duration::from_secs(30)).await,
        Err(meshmallow_cache::memory::AdmittedMemoryError::Full)
    ));
    store.remove(b"key");
    assert_eq!(budget.available_bytes(), 8);
    assert_eq!(budget.available_entries(), 1);
    store
        .put(b"other", b"x", Duration::from_secs(30))
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
#[cfg(feature = "store")]
async fn admitted_memory_store_reclaims_expired_rows_under_global_pressure() {
    let budget = Arc::new(TierBudget::new(2, 1));
    let store = MemoryStore::with_admission(1, 2, 16, budget).unwrap();
    store
        .put(b"a", b"1", Duration::from_millis(1))
        .await
        .unwrap();
    advance(Duration::from_millis(1)).await;
    store
        .put(b"b", b"2", Duration::from_secs(30))
        .await
        .expect("expired row should release the shared charge before admission retries");
    assert!(store.lookup(b"a").is_none());
    assert_eq!(store.lookup(b"b").unwrap().value.as_ref(), b"2");
}

#[tokio::test]
#[cfg(feature = "store")]
async fn failed_admission_does_not_change_the_hit_or_stale_fill_behavior() {
    let budget = Arc::new(TierBudget::new(1, 1));
    let store = MemoryStore::with_admission(1, 2, 16, budget).unwrap();
    let expires_at = Instant::now() + Duration::from_secs(30);
    let hit = store
        .read_through(b"key", Duration::from_secs(30), async move {
            Ok::<_, ()>(Some(meshmallow_cache::store::Hit {
                value: bytes::Bytes::from_static(b"large"),
                expires_at,
            }))
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hit.value.as_ref(), b"large");
    assert!(store.lookup(b"key").is_none());
}

#[cfg(feature = "store")]
#[test]
fn default_store_preserves_exhaustive_error_handling() {
    use meshmallow_cache::memory::MemoryError;
    fn classify(error: MemoryError) -> &'static str {
        match error {
            MemoryError::TooLarge => "size",
            MemoryError::InvalidCapacity => "capacity",
            MemoryError::InvalidExpiry => "expiry",
        }
    }
    let error = MemoryStore::new(0, 1, 1).err().unwrap();
    assert_eq!(classify(error), "capacity");
}
