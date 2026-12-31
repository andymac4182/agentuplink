#![cfg(feature = "disk")]

use meshmallow_cache::{
    admission::TierBudget,
    disk::{DiskError, DiskStore, DiskStoreConfig, IntegrityProvider, Sha256Integrity},
    store::Store,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use tempfile::TempDir;

fn config(root: &Path, disk: Arc<TierBudget>, memory: Arc<TierBudget>) -> DiskStoreConfig {
    let mut config = DiskStoreConfig::new(root, disk, memory);
    config.max_reconcile_files = 64;
    config.max_reconcile_bytes = 2 * 1024 * 1024;
    config.max_value_bytes = 512 * 1024;
    config
}

fn budgets(bytes: usize, entries: usize) -> (Arc<TierBudget>, Arc<TierBudget>) {
    (
        Arc::new(TierBudget::new(bytes, entries)),
        Arc::new(TierBudget::new(2 * 1024 * 1024, 64)),
    )
}

fn data_dir(root: &TempDir) -> std::path::PathBuf {
    root.path().join("mesh-cache-v1").join("objects")
}

fn committed_file_for_key(root: &TempDir, key: &[u8]) -> std::path::PathBuf {
    let digest = Sha256::digest(key);
    let prefix = format!("entry-{}-", hex(&digest));
    fs::read_dir(data_dir(root))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(&prefix)
        })
        .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap());
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap());
    }
    out
}

fn damage_last_byte(path: &Path) {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let end = file.seek(SeekFrom::End(-1)).unwrap();
    let mut byte = [0];
    file.read_exact(&mut byte).unwrap();
    file.seek(SeekFrom::Start(end)).unwrap();
    byte[0] ^= 0x80;
    file.write_all(&byte).unwrap();
    file.sync_all().unwrap();
}

#[tokio::test]
async fn store_is_immutable_and_pins_protect_entries_from_eviction() {
    let root = TempDir::new().unwrap();
    let (disk, memory) = budgets(16 * 1024, 2);
    let store = DiskStore::open(config(root.path(), Arc::clone(&disk), memory))
        .await
        .unwrap();

    store
        .put(b"tenant/one", b"alpha", Duration::from_secs(60))
        .await
        .unwrap();
    assert!(matches!(
        store
            .put(b"tenant/one", b"different", Duration::from_secs(60))
            .await,
        Err(DiskError::Conflict)
    ));
    store
        .put(b"tenant/two", b"beta", Duration::from_secs(60))
        .await
        .unwrap();

    let pin = store.get_pinned(b"tenant/one").await.unwrap().unwrap();
    assert_eq!(&pin.hit().value[..], b"alpha");
    assert!(fs::read_dir(data_dir(&root)).unwrap().all(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains("entry-")
    }));
    store
        .put(b"tenant/three", b"gamma", Duration::from_secs(60))
        .await
        .unwrap();

    assert!(store.get(b"tenant/one").await.unwrap().is_some());
    assert!(store.get(b"tenant/two").await.unwrap().is_none());
    assert!(store.get(b"tenant/three").await.unwrap().is_some());
    assert_eq!(store.stats().await.unwrap().entries, 2);
    drop(pin);
    store.close().await.unwrap();
}

#[tokio::test]
async fn impossible_write_does_not_evict_unrelated_values() {
    let root = TempDir::new().unwrap();
    let (disk, memory) = budgets(80, 4);
    let store = DiskStore::open(config(root.path(), Arc::clone(&disk), memory))
        .await
        .unwrap();
    store
        .put(b"a", b"b", Duration::from_secs(60))
        .await
        .unwrap();
    assert!(matches!(
        store.put(b"new", &[1; 20], Duration::from_secs(60)).await,
        Err(DiskError::Capacity)
    ));
    assert_eq!(&store.get(b"a").await.unwrap().unwrap().value[..], b"b");
    assert_eq!(store.stats().await.unwrap().entries, 1);
    store.close().await.unwrap();
}

#[tokio::test]
async fn churn_keeps_the_configured_entry_bound_and_fifo_survivors() {
    let root = TempDir::new().unwrap();
    let (disk, memory) = budgets(16 * 1024, 3);
    let store = DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap();
    for index in 0u8..40 {
        store
            .put(&[index], &[index], Duration::from_secs(60))
            .await
            .unwrap();
        assert!(store.stats().await.unwrap().entries <= 3);
    }
    for index in 0u8..37 {
        assert!(store.get(&[index]).await.unwrap().is_none());
    }
    for index in 37u8..40 {
        assert_eq!(
            &store.get(&[index]).await.unwrap().unwrap().value[..],
            &[index]
        );
    }
    store.close().await.unwrap();
}

#[tokio::test]
async fn hit_bytes_keep_memory_and_file_pins_until_the_last_clone_drops() {
    let root = TempDir::new().unwrap();
    let (disk, memory) = budgets(4096, 4);
    let store = DiskStore::open(config(root.path(), Arc::clone(&disk), Arc::clone(&memory)))
        .await
        .unwrap();
    let value = vec![7; 300];
    store
        .put(b"key", &value, Duration::from_secs(60))
        .await
        .unwrap();

    let hit = store.get(b"key").await.unwrap().unwrap();
    let retained = hit.value.clone();
    drop(hit);
    assert_eq!(memory.available_bytes(), 2 * 1024 * 1024 - value.len());
    assert_eq!(&retained[..], &value);
    drop(retained);
    assert_eq!(memory.available_bytes(), 2 * 1024 * 1024);
    assert_eq!(memory.available_entries(), 64);
    store.close().await.unwrap();
}

#[tokio::test]
async fn restart_reconciles_existing_files_without_charging_headroom_twice() {
    let root = TempDir::new().unwrap();
    let (disk, memory) = budgets(4096, 4);
    let store = DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap();
    store
        .put(b"persisted", b"after restart", Duration::from_secs(60))
        .await
        .unwrap();
    let stage = data_dir(&root).join("stage-42-100-999.tmp");
    fs::write(&stage, b"incomplete staging bytes").unwrap();
    store.close().await.unwrap();

    let free = Arc::new(std::sync::atomic::AtomicUsize::new(128));
    let free_for_probe = Arc::clone(&free);
    let disk = Arc::new(TierBudget::with_headroom_probe(4096, 4, 127, move || {
        Some(free_for_probe.load(Ordering::Acquire))
    }));
    let memory = Arc::new(TierBudget::new(4096, 4));
    let reopened = DiskStore::open(config(root.path(), Arc::clone(&disk), memory))
        .await
        .unwrap();
    assert!(!stage.exists());
    assert_eq!(disk.available_entries(), 3);
    assert_eq!(
        disk.available_bytes(),
        4096 - (68 + b"persisted".len() + b"after restart".len())
    );
    assert_eq!(
        &reopened.get(b"persisted").await.unwrap().unwrap().value[..],
        b"after restart"
    );
    reopened.close().await.unwrap();
}

#[tokio::test]
async fn failed_reconciliation_admission_preserves_valid_files() {
    let root = TempDir::new().unwrap();
    let (disk, memory) = budgets(4096, 2);
    let store = DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap();
    store
        .put(
            b"key",
            b"larger than the restored memory budget",
            Duration::from_secs(60),
        )
        .await
        .unwrap();
    let path = committed_file_for_key(&root, b"key");
    store.close().await.unwrap();

    let disk = Arc::new(TierBudget::new(4096, 2));
    let memory = Arc::new(TierBudget::new(8, 2));
    assert!(matches!(
        DiskStore::open(config(root.path(), disk, memory)).await,
        Err(DiskError::Capacity)
    ));
    assert!(path.exists());

    let (disk, memory) = budgets(4096, 2);
    let reopened = DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap();
    assert!(reopened.get(b"key").await.unwrap().is_some());
    reopened.close().await.unwrap();
}

#[tokio::test]
async fn startup_removes_corrupt_records_and_expired_values() {
    let root = TempDir::new().unwrap();
    let (disk, memory) = budgets(8192, 4);
    let store = DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap();
    store
        .put(b"corrupt", b"will be changed", Duration::from_secs(60))
        .await
        .unwrap();
    store
        .put(b"expired", b"short lived", Duration::from_millis(30))
        .await
        .unwrap();
    let corrupt_path = committed_file_for_key(&root, b"corrupt");
    store.close().await.unwrap();
    damage_last_byte(&corrupt_path);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let (disk, memory) = budgets(8192, 4);
    let reopened = DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap();
    assert!(reopened.get(b"corrupt").await.unwrap().is_none());
    assert!(reopened.get(b"expired").await.unwrap().is_none());
    assert_eq!(reopened.stats().await.unwrap().entries, 0);
    reopened.close().await.unwrap();
}

#[tokio::test]
async fn corruption_after_open_is_reported_and_removed() {
    let root = TempDir::new().unwrap();
    let (disk, memory) = budgets(4096, 2);
    let store = DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap();
    store
        .put(b"key", b"verified", Duration::from_secs(60))
        .await
        .unwrap();
    damage_last_byte(&committed_file_for_key(&root, b"key"));
    assert!(matches!(store.get(b"key").await, Err(DiskError::Corrupt)));
    assert!(store.get(b"key").await.unwrap().is_none());
    store.close().await.unwrap();
}

#[tokio::test]
async fn conditional_cleanup_checks_the_exact_pinned_file() {
    let root = TempDir::new().unwrap();
    let (disk, memory) = budgets(8192, 4);
    let store = DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap();
    let key = b"observed";
    let ttl = Duration::from_secs(60);
    store.put(key, b"bad value", ttl).await.unwrap();
    let old = store.observe(key).await.unwrap().unwrap();

    store.invalidate(key).await.unwrap();
    store.put(key, b"valid new value", ttl).await.unwrap();
    store.invalidate_observed(key, &old).await.unwrap();
    let new = store.observe(key).await.unwrap().unwrap();
    assert_eq!(new.hit().value.as_ref(), b"valid new value");

    store.invalidate_observed(key, &new).await.unwrap();
    assert!(store.get(key).await.unwrap().is_none());
    drop((old, new));
    store.close().await.unwrap();

    let (disk, memory) = budgets(8192, 4);
    let reopened = DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap();
    assert!(reopened.get(key).await.unwrap().is_none());
    reopened.close().await.unwrap();
}

#[tokio::test]
async fn reopen_rejects_truncated_oversized_and_invalid_header_records() {
    let root = TempDir::new().unwrap();
    let (disk, memory) = budgets(8192, 8);
    let initial = config(root.path(), disk, memory);
    let max_value = initial.max_value_bytes;
    let store = DiskStore::open(initial).await.unwrap();
    let bad_keys = [b"truncated".as_slice(), b"oversized", b"bad-header"];
    for key in bad_keys.into_iter().chain([b"healthy".as_slice()]) {
        store
            .put(key, b"synthetic", Duration::from_secs(60))
            .await
            .unwrap();
    }
    store.close().await.unwrap();

    let truncated = committed_file_for_key(&root, bad_keys[0]);
    let oversized = committed_file_for_key(&root, bad_keys[1]);
    let header = committed_file_for_key(&root, bad_keys[2]);
    let write = |path: &Path| OpenOptions::new().write(true).open(path).unwrap();
    write(&truncated)
        .set_len(fs::metadata(&truncated).unwrap().len() - 1)
        .unwrap();
    write(&oversized)
        .set_len((max_value + 4096) as u64)
        .unwrap();
    write(&header).write_all(b"invalid stored header").unwrap();

    let (disk, memory) = budgets(8192, 8);
    let reopened = DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap();
    for key in bad_keys {
        assert!(reopened.get(key).await.unwrap().is_none());
    }
    assert!(!truncated.exists() && !oversized.exists() && !header.exists());
    let healthy = reopened.get(b"healthy").await.unwrap().unwrap();
    assert_eq!(healthy.value.as_ref(), b"synthetic");
    assert_eq!(reopened.stats().await.unwrap().entries, 1);
    drop(healthy);
    reopened.close().await.unwrap();
}

struct GateIntegrity {
    entered: Arc<AtomicBool>,
    release: Arc<AtomicBool>,
}

impl IntegrityProvider for GateIntegrity {
    fn digest(
        &self,
        key: &[u8],
        value: &[u8],
        expires_unix_ms: u64,
        created_unix_ms: u64,
    ) -> [u8; 32] {
        self.entered.store(true, Ordering::Release);
        while !self.release.load(Ordering::Acquire) {
            thread::yield_now();
        }
        let mut hash = Sha256::new();
        hash.update(b"mesh-cache-record-v1\0");
        hash.update((key.len() as u64).to_le_bytes());
        hash.update(key);
        hash.update((value.len() as u64).to_le_bytes());
        hash.update(value);
        hash.update(expires_unix_ms.to_le_bytes());
        hash.update(created_unix_ms.to_le_bytes());
        hash.finalize().into()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_write_releases_reservations_without_leaving_staging_files() {
    let root = TempDir::new().unwrap();
    let (disk, memory) = budgets(4096, 2);
    let entered = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let mut settings = config(root.path(), Arc::clone(&disk), Arc::clone(&memory));
    settings.integrity = Arc::new(GateIntegrity {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    let store = Arc::new(DiskStore::open(settings).await.unwrap());
    let writer_store = Arc::clone(&store);
    let writer = tokio::spawn(async move {
        writer_store
            .put(b"cancel", b"not committed", Duration::from_secs(60))
            .await
    });
    while !entered.load(Ordering::Acquire) {
        tokio::task::yield_now().await;
    }
    let staged = fs::read_dir(data_dir(&root))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert!(staged.file_name().to_string_lossy().starts_with("stage-"));
    writer.abort();
    let cancelled = writer.await;
    release.store(true, Ordering::Release);
    assert!(cancelled.unwrap_err().is_cancelled());

    assert_eq!(store.stats().await.unwrap().entries, 0);
    assert_eq!(disk.available_bytes(), 4096);
    assert_eq!(memory.available_bytes(), 2 * 1024 * 1024);
    assert_eq!(fs::read_dir(data_dir(&root)).unwrap().count(), 0);
    Arc::try_unwrap(store).ok().unwrap().close().await.unwrap();
}

#[tokio::test]
async fn entry_and_reconciliation_limits_reject_unsafe_inputs() {
    let root = TempDir::new().unwrap();
    let not_directory = root.path().join("file");
    fs::write(&not_directory, b"occupied").unwrap();
    let (disk, memory) = budgets(4096, 2);
    let error = DiskStore::open(config(&not_directory, disk, memory))
        .await
        .err()
        .unwrap();
    assert!(matches!(error, DiskError::Io(_) | DiskError::InvalidConfig));

    let (disk, memory) = budgets(4096, 2);
    let store = DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap();
    assert!(matches!(
        store
            .put(&vec![0; 17 * 1024], b"x", Duration::from_secs(1))
            .await,
        Err(DiskError::KeyTooLarge)
    ));
    assert!(matches!(
        store
            .put(b"x", &vec![0; 513 * 1024], Duration::from_secs(1))
            .await,
        Err(DiskError::ValueTooLarge)
    ));
    store.close().await.unwrap();
}

#[tokio::test]
async fn a_directory_has_one_writer_and_reopens_after_close() {
    let root = TempDir::new().unwrap();
    let (disk, memory) = budgets(4096, 2);
    let store = DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap();
    let (disk, memory) = budgets(4096, 2);
    assert!(matches!(
        DiskStore::open(config(root.path(), disk, memory)).await,
        Err(DiskError::AlreadyOpen)
    ));
    store.close().await.unwrap();
    let (disk, memory) = budgets(4096, 2);
    DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
}

#[tokio::test]
async fn pin_keeps_the_store_locked_until_the_active_read_is_released() {
    let root = TempDir::new().unwrap();
    let (disk, memory) = budgets(4096, 2);
    let store = DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap();
    store
        .put(b"key", b"pinned", Duration::from_secs(60))
        .await
        .unwrap();
    let pin = store.get_pinned(b"key").await.unwrap().unwrap();
    store.close().await.unwrap();

    let (disk, memory) = budgets(4096, 2);
    assert!(matches!(
        DiskStore::open(config(root.path(), disk, memory)).await,
        Err(DiskError::AlreadyOpen)
    ));
    drop(pin);
    let (disk, memory) = budgets(4096, 2);
    let reopened = DiskStore::open(config(root.path(), disk, memory))
        .await
        .unwrap();
    assert_eq!(
        &reopened.get(b"key").await.unwrap().unwrap().value[..],
        b"pinned"
    );
    reopened.close().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn a_symlinked_private_namespace_is_rejected() {
    let root = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    std::os::unix::fs::symlink(target.path(), root.path().join("mesh-cache-v1")).unwrap();
    let (disk, memory) = budgets(4096, 2);
    assert!(matches!(
        DiskStore::open(config(root.path(), disk, memory)).await,
        Err(DiskError::InvalidConfig)
    ));
}

#[test]
fn sha256_provider_is_deterministic_and_key_sensitive() {
    let provider = Sha256Integrity;
    let digest = provider.digest(b"key", b"value", 10, 11);
    assert!(provider.verify(b"key", b"value", 10, 11, &digest));
    assert!(!provider.verify(b"other", b"value", 10, 11, &digest));
}
