use super::*;
use mesh_cache::{
    admission::TierBudget,
    disk::{DiskStore, DiskStoreConfig, IntegrityProvider},
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    thread,
};

struct TrustedContent {
    length: u64,
    digest: [u8; 32],
}

impl TrustedContent {
    fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            length: bytes.len() as u64,
            digest: Sha256::digest(bytes).into(),
        }
    }

    fn matches(&self, bytes: &[u8]) -> bool {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        bytes.len() as u64 == self.length && digest == self.digest
    }
}

struct DigestVerifier {
    hash: Sha256,
    expected: [u8; 32],
}

impl DigestVerifier {
    fn new(expected: [u8; 32]) -> Self {
        Self {
            hash: Sha256::new(),
            expected,
        }
    }
}

impl meshmallow_cache_distributed::stream::Verifier for DigestVerifier {
    fn update(&mut self, chunk: &[u8]) {
        self.hash.update(chunk);
    }

    fn finish(self) -> bool {
        let digest: [u8; 32] = self.hash.finalize().into();
        digest == self.expected
    }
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

fn qualification_disk_config(
    root: &Path,
    disk_budget: Arc<TierBudget>,
    memory_budget: Arc<TierBudget>,
) -> DiskStoreConfig {
    let mut config = DiskStoreConfig::new(root, disk_budget, memory_budget);
    config.max_key_bytes = 256;
    config.max_value_bytes = 4096;
    config.max_reconcile_files = 64;
    config.max_reconcile_bytes = 1024 * 1024;
    config
}

fn qualification_record_path(data_dir: &Path, key: &[u8]) -> PathBuf {
    let digest: [u8; 32] = Sha256::digest(key).into();
    let prefix = format!("entry-{}-", hex(&digest));
    fs::read_dir(data_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix))
        })
        .unwrap()
}

fn qualification_record_exists(data_dir: &Path, key: &[u8]) -> bool {
    let digest: [u8; 32] = Sha256::digest(key).into();
    let prefix = format!("entry-{}-", hex(&digest));
    fs::read_dir(data_dir).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(&prefix)
    })
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from_digit(u32::from(byte >> 4), 16).unwrap());
        output.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap());
    }
    output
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

fn truncate_record(path: &Path) {
    OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_len(fs::metadata(path).unwrap().len() - 1)
        .unwrap();
}

fn oversize_record(path: &Path) {
    OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_len(8192)
        .unwrap();
}

fn damage_expiry_metadata(path: &Path) {
    // The v1 header stores the expiry after magic, key length and value length.
    const EXPIRY_OFFSET: u64 = 8 + 4 + 8;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    file.seek(SeekFrom::Start(EXPIRY_OFFSET)).unwrap();
    let mut byte = [0];
    file.read_exact(&mut byte).unwrap();
    file.seek(SeekFrom::Start(EXPIRY_OFFSET)).unwrap();
    byte[0] ^= 1;
    file.write_all(&byte).unwrap();
    file.sync_all().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corruption_qualification_joins_faults_fallback_cleanup_and_restart() {
    use meshmallow_cache_distributed::stream::{VerifyError, verify_to_stage};

    let small_good = b"verified payload";
    let expected_small = TrustedContent::from_bytes(small_good);
    let large_good = vec![0x5a; 128 * 1024];
    let expected_large = TrustedContent::from_bytes(&large_good);
    let deadline = Instant::now() + Duration::from_secs(5);

    let mut wrong_stream = large_good.clone();
    wrong_stream[17] ^= 1;
    let wrong_result = verify_to_stage(
        &wrong_stream[..],
        Vec::new(),
        DigestVerifier::new(expected_large.digest),
        expected_large.length,
        expected_large.length,
        deadline,
    )
    .await;
    assert!(matches!(wrong_result, Err(VerifyError::Rejected)));
    let truncated_result = verify_to_stage(
        &large_good[..large_good.len() - 1],
        Vec::new(),
        DigestVerifier::new(expected_large.digest),
        expected_large.length,
        expected_large.length,
        deadline,
    )
    .await;
    assert!(matches!(truncated_result, Err(VerifyError::Truncated)));
    let mut oversized_stream = large_good.clone();
    oversized_stream.push(0x33);
    let oversized_result = verify_to_stage(
        &oversized_stream[..],
        Vec::new(),
        DigestVerifier::new(expected_large.digest),
        expected_large.length,
        expected_large.length,
        deadline,
    )
    .await;
    assert!(matches!(oversized_result, Err(VerifyError::TooLarge)));
    let verified_stage = verify_to_stage(
        &large_good[..],
        Vec::new(),
        DigestVerifier::new(expected_large.digest),
        expected_large.length,
        expected_large.length,
        deadline,
    )
    .await
    .unwrap();
    assert_eq!(verified_stage.into_inner(), large_good);

    let root = tempfile::tempdir().unwrap();
    let disk_config = || {
        qualification_disk_config(
            root.path(),
            Arc::new(TierBudget::new(1024 * 1024, 16)),
            Arc::new(TierBudget::new(1024 * 1024, 16)),
        )
    };
    let initial = DiskStore::open(disk_config()).await.unwrap();
    for (key, value) in [
        (b"wrong-byte".as_slice(), b"persisted bytes".as_slice()),
        (b"truncated".as_slice(), b"persisted bytes".as_slice()),
        (b"oversized".as_slice(), b"persisted bytes".as_slice()),
        (b"bad-metadata".as_slice(), b"persisted bytes".as_slice()),
        (b"healthy".as_slice(), b"healthy persisted bytes".as_slice()),
        (b"fallback".as_slice(), b"verifieD payload".as_slice()),
        (b"all-invalid".as_slice(), b"bad cache row".as_slice()),
    ] {
        initial
            .put(key, value, Duration::from_secs(60))
            .await
            .unwrap();
    }
    let data_dir = initial.data_dir().to_path_buf();
    initial.close().await.unwrap();

    damage_last_byte(&qualification_record_path(&data_dir, b"wrong-byte"));
    truncate_record(&qualification_record_path(&data_dir, b"truncated"));
    oversize_record(&qualification_record_path(&data_dir, b"oversized"));
    damage_expiry_metadata(&qualification_record_path(&data_dir, b"bad-metadata"));
    let stale_stage = data_dir.join("stage-42-100-999.tmp");
    fs::write(&stale_stage, b"incomplete private stage").unwrap();

    let disk = Arc::new(DiskStore::open(disk_config()).await.unwrap());
    for key in [
        b"wrong-byte".as_slice(),
        b"truncated",
        b"oversized",
        b"bad-metadata",
    ] {
        assert!(disk.get(key).await.unwrap().is_none());
        assert!(!qualification_record_exists(&data_dir, key));
    }
    assert!(!stale_stage.exists());
    assert_eq!(disk.stats().await.unwrap().entries, 3);
    assert_eq!(
        disk.get(b"healthy").await.unwrap().unwrap().value.as_ref(),
        b"healthy persisted bytes"
    );

    let fallback_key = b"fallback";
    let fallback_peers = vec!["peer-a".to_owned(), "peer-b".to_owned()];
    let fallback_config = config();
    let read_order = Placement::new(
        fallback_config.replication_factor,
        fallback_config.placement_seed,
    )
    .unwrap()
    .select_count(fallback_key, fallback_peers.clone(), 2);
    let fallback_values = BTreeMap::from([
        (read_order[0].clone(), hit(b"verifieD payload")),
        (read_order[1].clone(), hit(small_good)),
    ]);
    let mut fallback_state =
        PeerState::new(fallback_peers, fallback_values).expecting_get(small_good);
    fallback_state.delayed_peer = Some((read_order[1].clone(), Duration::from_millis(15)));
    let fallback_peers = TestPeers(Arc::new(fallback_state));
    let fallback_origin = CountingStore::new(memory());
    let fallback_local = Arc::new(memory());
    let (fallback_engine, _fallback_maintenance) = Engine::new(
        fallback_config,
        Arc::clone(&fallback_local),
        Arc::clone(&disk),
        fallback_origin.clone(),
        fallback_peers.clone(),
    )
    .unwrap();
    let fallback = fallback_engine
        .get_verified(fallback_key, |value| expected_small.matches(value))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fallback.value.as_ref(), small_good);
    assert_eq!(fallback_peers.0.gets.load(Ordering::Relaxed), 2);
    assert_eq!(fallback_peers.0.rejected_gets.load(Ordering::Relaxed), 1);
    assert_eq!(fallback_origin.reads.load(Ordering::Relaxed), 0);
    assert_eq!(
        fallback_local
            .get(fallback_key)
            .await
            .unwrap()
            .unwrap()
            .value
            .as_ref(),
        small_good
    );
    assert_eq!(
        disk.get(fallback_key)
            .await
            .unwrap()
            .unwrap()
            .value
            .as_ref(),
        small_good
    );
    let next_fallback = fallback_engine
        .get_verified(fallback_key, |value| expected_small.matches(value))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(next_fallback.value.as_ref(), small_good);
    assert_eq!(fallback_peers.0.gets.load(Ordering::Relaxed), 2);
    assert_eq!(fallback_origin.reads.load(Ordering::Relaxed), 0);
    drop(next_fallback);
    drop(fallback);
    drop(fallback_engine);

    let replacement_key = b"replacement";
    let replacement_inner = Arc::new(memory());
    put(&replacement_inner, replacement_key, b"wrong payload").await;
    let replacement_store = ReplacingStore {
        inner: Arc::clone(&replacement_inner),
        remaining_replacement: AtomicBool::new(true),
        replacement: small_good,
    };
    let replacement_origin = CountingStore::new(memory());
    let replacement_peers = TestPeers(Arc::new(PeerState::new(Vec::new(), BTreeMap::new())));
    let (replacement_engine, _replacement_maintenance) = Engine::new(
        config(),
        replacement_store,
        memory(),
        replacement_origin.clone(),
        replacement_peers,
    )
    .unwrap();
    assert!(
        replacement_engine
            .get_verified(replacement_key, |value| expected_small.matches(value))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        replacement_inner
            .get(replacement_key)
            .await
            .unwrap()
            .unwrap()
            .value
            .as_ref(),
        small_good
    );
    let replacement_read = replacement_engine
        .get_verified(replacement_key, |value| expected_small.matches(value))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replacement_read.value.as_ref(), small_good);
    assert_eq!(replacement_origin.reads.load(Ordering::Relaxed), 1);
    drop(replacement_read);
    drop(replacement_engine);

    let all_invalid_key = b"all-invalid";
    let invalid_local = Arc::new(memory());
    put(&invalid_local, all_invalid_key, b"xalid local row").await;
    let invalid_origin = CountingStore::new(memory());
    put(&invalid_origin, all_invalid_key, b"wrong origin bytes").await;
    let invalid_names = vec!["bad-peer-a".to_owned(), "bad-peer-b".to_owned()];
    let invalid_values = BTreeMap::from([
        (invalid_names[0].clone(), hit(b"wrong peer bytes")),
        (
            invalid_names[1].clone(),
            hit(b"verified payload with suffix"),
        ),
    ]);
    let invalid_peers = TestPeers(Arc::new(
        PeerState::new(invalid_names, invalid_values).expecting_get(small_good),
    ));
    let invalid_coordinator = TestCoordinator::new(false).expecting_publication(small_good);
    let invalid_publications = Arc::clone(&invalid_coordinator.publishes);
    let invalid_publish_values = Arc::clone(&invalid_coordinator.rejected_publications);
    let (invalid_engine, _invalid_maintenance) = Engine::new(
        config(),
        Arc::clone(&invalid_local),
        Arc::clone(&disk),
        invalid_origin.clone(),
        invalid_peers.clone(),
    )
    .unwrap();
    let invalid_engine = invalid_engine.with_coordinator(invalid_coordinator);
    assert!(matches!(
        invalid_engine
            .get_verified(all_invalid_key, |value| expected_small.matches(value))
            .await,
        Err(EngineError::RejectedValue)
    ));
    assert!(invalid_local.get(all_invalid_key).await.unwrap().is_none());
    assert!(disk.get(all_invalid_key).await.unwrap().is_none());
    assert_eq!(invalid_peers.0.rejected_gets.load(Ordering::Relaxed), 2);
    assert_eq!(invalid_origin.reads.load(Ordering::Relaxed), 1);
    assert_eq!(invalid_publications.load(Ordering::Relaxed), 0);
    assert_eq!(invalid_publish_values.load(Ordering::Relaxed), 0);
    assert_eq!(invalid_peers.0.puts.load(Ordering::Relaxed), 0);
    assert_eq!(invalid_peers.0.adverts.load(Ordering::Relaxed), 0);
    drop(invalid_engine);

    let coordinated_key = b"coordinated";
    let coordinated_origin = CountingStore::new(memory());
    put(&coordinated_origin, coordinated_key, small_good).await;
    let coordinated_peer_state = PeerState::new(vec!["replica".to_owned()], BTreeMap::new())
        .expecting_get(small_good)
        .expecting_put(small_good);
    let coordinated_peers = TestPeers(Arc::new(coordinated_peer_state));
    let coordinated = TestCoordinator::new(false).expecting_publication(small_good);
    let publications = Arc::clone(&coordinated.publishes);
    let rejected_publications = Arc::clone(&coordinated.rejected_publications);
    let (coordinated_engine, maintenance) = Engine::new(
        config(),
        memory(),
        Arc::clone(&disk),
        coordinated_origin.clone(),
        coordinated_peers.clone(),
    )
    .unwrap();
    let coordinated_engine = coordinated_engine.with_coordinator(coordinated);
    let maintenance_task = tokio::spawn(maintenance.run());
    let coordinated_hit = coordinated_engine
        .get_verified(coordinated_key, |value| expected_small.matches(value))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(coordinated_hit.value.as_ref(), small_good);
    tokio::time::timeout(Duration::from_secs(2), async {
        while coordinated_peers.0.adverts.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(publications.load(Ordering::Relaxed), 1);
    assert_eq!(rejected_publications.load(Ordering::Relaxed), 0);
    assert_eq!(coordinated_peers.0.puts.load(Ordering::Relaxed), 1);
    assert_eq!(coordinated_peers.0.rejected_puts.load(Ordering::Relaxed), 0);
    assert_eq!(coordinated_peers.0.adverts.load(Ordering::Relaxed), 1);
    assert_eq!(coordinated_origin.reads.load(Ordering::Relaxed), 1);
    assert_eq!(
        coordinated_engine
            .get_verified(coordinated_key, |value| expected_small.matches(value))
            .await
            .unwrap()
            .unwrap()
            .value
            .as_ref(),
        small_good
    );
    drop(coordinated_hit);
    drop(coordinated_engine);
    maintenance_task.abort();
    let _ = maintenance_task.await;

    let disk = Arc::try_unwrap(disk).ok().unwrap();
    disk.close().await.unwrap();
    let reopened = DiskStore::open(disk_config()).await.unwrap();
    for key in [
        b"wrong-byte".as_slice(),
        b"truncated",
        b"oversized",
        b"bad-metadata",
        b"all-invalid",
    ] {
        assert!(reopened.get(key).await.unwrap().is_none());
    }
    assert_eq!(
        reopened
            .get(fallback_key)
            .await
            .unwrap()
            .unwrap()
            .value
            .as_ref(),
        small_good
    );
    assert_eq!(
        reopened
            .get(coordinated_key)
            .await
            .unwrap()
            .unwrap()
            .value
            .as_ref(),
        small_good
    );
    reopened.close().await.unwrap();

    let stage_root = tempfile::tempdir().unwrap();
    let stage_disk_budget = Arc::new(TierBudget::new(64 * 1024, 4));
    let stage_memory_budget = Arc::new(TierBudget::new(64 * 1024, 4));
    let stage_entered = Arc::new(AtomicBool::new(false));
    let stage_release = Arc::new(AtomicBool::new(false));
    let mut stage_config = qualification_disk_config(
        stage_root.path(),
        Arc::clone(&stage_disk_budget),
        Arc::clone(&stage_memory_budget),
    );
    stage_config.integrity = Arc::new(GateIntegrity {
        entered: Arc::clone(&stage_entered),
        release: Arc::clone(&stage_release),
    });
    let stage_store = Arc::new(DiskStore::open(stage_config).await.unwrap());
    let stage_budget_before = stage_disk_budget.available_bytes();
    let stage_writer_store = Arc::clone(&stage_store);
    let stage_writer = tokio::spawn(async move {
        stage_writer_store
            .put(b"staged", small_good, Duration::from_secs(60))
            .await
    });
    let stage_entered_result = tokio::time::timeout(Duration::from_secs(2), async {
        while !stage_entered.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let stage_budget_during = stage_disk_budget.available_bytes();
    let stage_reserved_bytes = stage_budget_before.saturating_sub(stage_budget_during);
    let staging_names = fs::read_dir(stage_store.data_dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let private_stage_only = staging_names.len() == 1
        && staging_names[0].starts_with("stage-")
        && stage_reserved_bytes > 0;
    stage_release.store(true, Ordering::Release);
    let stage_write_result = stage_writer.await.unwrap();
    assert!(stage_entered_result.is_ok());
    assert!(private_stage_only);
    stage_write_result.unwrap();
    assert_eq!(stage_store.stats().await.unwrap().entries, 1);
    Arc::try_unwrap(stage_store)
        .ok()
        .unwrap()
        .close()
        .await
        .unwrap();

    let stage_reopened = DiskStore::open(qualification_disk_config(
        stage_root.path(),
        Arc::new(TierBudget::new(64 * 1024, 4)),
        Arc::new(TierBudget::new(64 * 1024, 4)),
    ))
    .await
    .unwrap();
    assert_eq!(
        stage_reopened
            .get(b"staged")
            .await
            .unwrap()
            .unwrap()
            .value
            .as_ref(),
        small_good
    );
    stage_reopened.close().await.unwrap();

    println!(
        "mesh-corruption-qualification-v1 stream_faults=3 persisted_faults=4 stale_stage_removed=1 peer_rejections=1 fallback=healthy_peer origin_reads_after_fallback=0 next_read_repaired=1 all_invalid_refused=1 exact_cleanup_preserved=1 valid_publications=1 invalid_publications=0 verified_replica_writes=1 advertisements=1 private_stage_reservation_bytes={stage_reserved_bytes} rejected_rows_absent_after_restart=1 repaired_rows_survive_restart=1 large_reference_integration=not_exercised coordinator=synthetic"
    );
}
