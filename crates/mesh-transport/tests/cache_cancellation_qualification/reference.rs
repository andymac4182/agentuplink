//! Join the reference coordinator, real disk tier and authenticated peer body.
//! The application supplies the versioned reference format and trusted digest.

use std::{
    future::Future,
    io,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::Bytes;
use http::StatusCode;
use mesh_cache::admission::TierBudget;
use mesh_cache_distributed::{
    Store,
    disk::{DiskStore, DiskStoreConfig},
    engine::FailureCertainty,
    reference::{
        AdmittedStage, ReferenceConfig, ReferenceCoordinator, ReferenceError,
        ReferenceMutationError, ReferenceStore,
    },
    stream::{Verified, Verifier, VerifyError},
};
use mesh_coordination::InMemoryBackend;
use mesh_test_support::cancellation::{ResourceKind, ResourceLedger};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, DuplexStream, ReadBuf, duplex},
    sync::{Notify, mpsc},
    time::{Instant, timeout_at},
};

use super::{
    AbortOnDrop, CASE_TIMEOUT, CancelOnDrop, Carrier, GatedStage, Pki, PrivateStage,
    STAGE_PREFIX_BYTES, TestResult, pump_response, require_empty_request,
};

const LARGE_REFERENCE_BYTES: usize = 128 * 1024;
const REFERENCE_KEY: &[u8] = b"joined-large-object";
const REFERENCE_VERSION: &[u8] = b"sha256-v1";
const CANCELLED_REFERENCE_KEY: &[u8] = b"joined-cancelled-object";

struct ReferenceDigestVerifier {
    digest: Sha256,
    expected: [u8; 32],
}

impl ReferenceDigestVerifier {
    fn new(expected: &[u8]) -> Self {
        Self {
            digest: Sha256::new(),
            expected: Sha256::digest(expected).into(),
        }
    }
}

impl Verifier for ReferenceDigestVerifier {
    fn update(&mut self, chunk: &[u8]) {
        self.digest.update(chunk);
    }

    fn finish(self) -> bool {
        let digest: [u8; 32] = self.digest.finalize().into();
        digest == self.expected
    }
}

type ReferenceReader = Box<dyn AsyncRead + Unpin + Send>;

struct PeerBodyReader {
    reader: DuplexStream,
    pump: AbortOnDrop<Result<(), String>>,
}

impl AsyncRead for PeerBodyReader {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buffer.remaining();
        ready!(Pin::new(&mut this.reader).poll_read(context, buffer))?;
        // Closing the duplex writer also signals EOF on a reset or task failure.
        // The verifier's final probe must see the actual carrier outcome.
        if before != 0
            && before == buffer.remaining()
            && let Some(task) = this.pump.0.as_mut()
        {
            let result = ready!(Pin::new(task).poll(context));
            this.pump.0 = None;
            result
                .map_err(io::Error::other)?
                .map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn peer_reset_after_exact_length_fails_the_eof_probe() -> TestResult {
    use tokio::io::AsyncWriteExt;
    let (mut writer, reader) = duplex(4);
    let pump = tokio::spawn(async move {
        writer.write_all(b"body").await.unwrap();
        Err("peer reset".to_owned())
    });
    let result = mesh_cache_distributed::stream::verify_to_stage(
        PeerBodyReader {
            reader,
            pump: AbortOnDrop(Some(pump)),
        },
        Vec::new(),
        ReferenceDigestVerifier::new(b"body"),
        4,
        4,
        Instant::now() + CASE_TIMEOUT,
    )
    .await;
    assert!(matches!(result, Err(VerifyError::Io(error)) if error.to_string() == "peer reset"));
    Ok(())
}

struct DiskReferenceStore {
    disk: Arc<DiskStore>,
    stage_directory: PathBuf,
    ledger: ResourceLedger,
    stage_paths: mpsc::Sender<PathBuf>,
    cancel_stage_entered: Arc<Notify>,
    commits: AtomicUsize,
    opens: AtomicUsize,
}

impl DiskReferenceStore {
    fn reference_key(reference: &Bytes) -> Vec<u8> {
        let mut key = b"joined-reference-v1\0".to_vec();
        key.extend_from_slice(reference);
        key
    }
}

impl ReferenceStore for DiskReferenceStore {
    type Reference = Bytes;
    type Stage = GatedStage;
    type Reader = ReferenceReader;
    type Error = io::Error;

    fn reference_for(&self, key: &[u8], version: &[u8]) -> Result<Self::Reference, Self::Error> {
        let key_len = u32::try_from(key.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "key is too large"))?;
        let version_len = u32::try_from(version.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "version is too large"))?;
        let mut reference = Vec::with_capacity(8 + key.len() + version.len());
        reference.extend_from_slice(&key_len.to_be_bytes());
        reference.extend_from_slice(key);
        reference.extend_from_slice(&version_len.to_be_bytes());
        reference.extend_from_slice(version);
        Ok(Bytes::from(reference))
    }

    fn encode_reference(&self, reference: &Self::Reference) -> Result<Bytes, Self::Error> {
        Ok(reference.clone())
    }

    fn decode_reference(&self, encoded: &[u8]) -> Result<Self::Reference, Self::Error> {
        Ok(Bytes::copy_from_slice(encoded))
    }

    fn validate_reference(
        &self,
        reference: &Self::Reference,
        key: &[u8],
        version: &[u8],
    ) -> Result<bool, Self::Error> {
        Ok(reference == &self.reference_for(key, version)?)
    }

    async fn create_stage(
        &self,
        key: &[u8],
        _version: &[u8],
        expected_len: u64,
        deadline: Instant,
    ) -> Result<Self::Stage, Self::Error> {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "reference stage deadline elapsed",
            ));
        }
        let expected_bytes = usize::try_from(expected_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "stage is too large"))?;
        let stage =
            PrivateStage::new_with_bytes(&self.stage_directory, &self.ledger, expected_bytes)?;
        self.stage_paths
            .try_send(stage.path.clone())
            .map_err(|_| io::Error::other("expected exactly one private stage per transfer"))?;
        if key == CANCELLED_REFERENCE_KEY {
            Ok(GatedStage::hold_after(
                stage,
                STAGE_PREFIX_BYTES,
                Arc::clone(&self.cancel_stage_entered),
            ))
        } else {
            Ok(GatedStage::open(stage))
        }
    }

    async fn open_reference(
        &self,
        reference: &Self::Reference,
        deadline: Instant,
    ) -> Result<Self::Reader, Self::Error> {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "reference read deadline elapsed",
            ));
        }
        let hit = self
            .disk
            .get(&Self::reference_key(reference))
            .await
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "reference is absent"))?;
        self.opens.fetch_add(1, Ordering::AcqRel);
        Ok(Box::new(std::io::Cursor::new(hit.value)))
    }

    async fn commit_verified(
        &self,
        reference: &Self::Reference,
        stage: &mut Verified<AdmittedStage<Self::Stage>>,
        expires_at: Instant,
        deadline: Instant,
    ) -> Result<(), ReferenceMutationError<Self::Error>> {
        if Instant::now() >= deadline {
            return Err(ReferenceMutationError::new(
                FailureCertainty::NotApplied,
                io::Error::new(io::ErrorKind::TimedOut, "reference commit deadline elapsed"),
            ));
        }
        let stage_path = &stage.as_inner().as_inner().stage.path;
        let value = tokio::fs::read(stage_path)
            .await
            .map_err(|error| ReferenceMutationError::new(FailureCertainty::NotApplied, error))?;
        if value.len() as u64 != stage.bytes_written() {
            return Err(ReferenceMutationError::new(
                FailureCertainty::NotApplied,
                io::Error::new(io::ErrorKind::InvalidData, "verified stage length changed"),
            ));
        }
        let ttl = expires_at.saturating_duration_since(Instant::now());
        if ttl.is_zero() {
            return Err(ReferenceMutationError::new(
                FailureCertainty::NotApplied,
                io::Error::new(io::ErrorKind::TimedOut, "reference expired before commit"),
            ));
        }
        match timeout_at(
            deadline,
            self.disk.put(&Self::reference_key(reference), &value, ttl),
        )
        .await
        {
            Ok(Ok(())) => {
                self.commits.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }
            Ok(Err(error)) => Err(ReferenceMutationError::new(
                FailureCertainty::Unknown,
                io::Error::other(error),
            )),
            Err(_) => Err(ReferenceMutationError::new(
                FailureCertainty::Unknown,
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "reference commit outcome is unknown",
                ),
            )),
        }
    }
}

async fn open_peer_reference_reader<C: Carrier>(
    client: C::Client,
    path: &'static str,
    ledger: ResourceLedger,
    deadline: Instant,
) -> io::Result<ReferenceReader> {
    let (send, mut recv) = C::open(&client, path.to_owned(), deadline)
        .await
        .map_err(io::Error::other)?;
    let mut send = CancelOnDrop::<C> { send, armed: true };
    C::finish_request(&mut send.send, deadline)
        .await
        .map_err(io::Error::other)?;
    let status = C::receive_response(&mut recv, deadline)
        .await
        .map_err(io::Error::other)?;
    if status != StatusCode::OK {
        return Err(io::Error::other(format!(
            "reference peer returned {status}"
        )));
    }
    let (writer, reader) = duplex(C::FLOW_CONTROL_WINDOW_BYTES);
    let stream = ledger
        .hold(ResourceKind::Streams, 1)
        .map_err(io::Error::other)?;
    let pump = tokio::spawn(async move {
        let _stream = stream;
        let mut send = send;
        let result = pump_response::<C>(recv, writer, ledger, deadline).await;
        if result.is_ok() {
            send.armed = false;
        }
        result
    });
    Ok(Box::new(PeerBodyReader {
        reader,
        pump: AbortOnDrop(Some(pump)),
    }))
}

async fn send_reference_response<C: Carrier>(
    server: &mut C::Server,
    value: Bytes,
    deadline: Instant,
) -> Result<(), String> {
    let stream = C::accept(server, deadline).await?;
    let (mut send, mut recv) = C::split_server(stream);
    require_empty_request::<C>(&mut recv, deadline).await?;
    C::send_response(&mut send, deadline).await?;
    for chunk in value.chunks(4 * 1024) {
        C::send_chunk(&mut send, Bytes::copy_from_slice(chunk), deadline).await?;
    }
    C::finish_response(&mut send, deadline).await
}

pub(super) async fn run<C: Carrier>() -> TestResult {
    let pki = Pki::new();
    let mut fixture = C::connect(&pki).await.map_err(io::Error::other)?;
    let client = C::client(&fixture);
    let ledger = ResourceLedger::default();
    let directory = tempfile::tempdir()?;
    let stage_directory = directory.path().join("reference-stages");
    std::fs::create_dir(&stage_directory)?;

    let disk = Arc::new(
        DiskStore::open(DiskStoreConfig::new(
            directory.path().join("reference-disk"),
            Arc::new(TierBudget::new(1024 * 1024, 8)),
            Arc::new(TierBudget::new(1024 * 1024, 8)),
        ))
        .await
        .map_err(io::Error::other)?,
    );
    let (stage_paths, mut stage_path_rx) = mpsc::channel(1);
    let cancel_stage_entered = Arc::new(Notify::new());
    let store = Arc::new(DiskReferenceStore {
        disk: Arc::clone(&disk),
        stage_directory,
        ledger: ledger.clone(),
        stage_paths,
        cancel_stage_entered: Arc::clone(&cancel_stage_entered),
        commits: AtomicUsize::new(0),
        opens: AtomicUsize::new(0),
    });
    let stage_limit = 2 * LARGE_REFERENCE_BYTES;
    let stage_budget = Arc::new(TierBudget::new(stage_limit, 4));
    let backend = Arc::new(InMemoryBackend::new(8).map_err(io::Error::other)?);
    let coordinator = Arc::new(
        ReferenceCoordinator::new(
            backend,
            format!("joined-reference-{}", C::NAME),
            Arc::clone(&stage_budget),
            ReferenceConfig {
                max_object_bytes: (2 * LARGE_REFERENCE_BYTES) as u64,
                lease_ttl: Duration::from_millis(250),
                renew_every: Duration::from_millis(50),
                ..ReferenceConfig::default()
            },
        )
        .map_err(io::Error::other)?,
    );

    let expected = Bytes::from(
        (0..LARGE_REFERENCE_BYTES)
            .map(|index| ((index.wrapping_mul(31).wrapping_add(7)) % 251) as u8)
            .collect::<Vec<_>>(),
    );
    let spawn_fill = |key: &'static [u8], path: &'static str, deadline: Instant| {
        let coordinator = Arc::clone(&coordinator);
        let store = Arc::clone(&store);
        let client = client.clone();
        let ledger = ledger.clone();
        let expected = expected.clone();
        tokio::spawn(async move {
            let _task = ledger
                .hold(ResourceKind::Tasks, 1)
                .expect("reference task counter has room");
            coordinator
                .get_or_fill(
                    store.as_ref(),
                    key,
                    REFERENCE_VERSION,
                    expected.len() as u64,
                    Duration::from_secs(10),
                    deadline,
                    || ReferenceDigestVerifier::new(&expected),
                    move || async move {
                        open_peer_reference_reader::<C>(client, path, ledger, deadline)
                            .await
                            .map(Some)
                    },
                )
                .await
        })
    };

    let mut corrupt = expected.to_vec();
    corrupt[17] ^= 1;
    let deadline = Instant::now() + CASE_TIMEOUT;
    let corrupt_fill = spawn_fill(REFERENCE_KEY, "/reference-corrupt", deadline);
    send_reference_response::<C>(C::server(&mut fixture), Bytes::from(corrupt), deadline)
        .await
        .map_err(io::Error::other)?;
    let corrupt_result = corrupt_fill.await.map_err(io::Error::other)?;
    assert!(matches!(
        corrupt_result,
        Err(ReferenceError::Verify(VerifyError::Rejected))
    ));
    let corrupt_stage_path = stage_path_rx.try_recv()?;
    assert!(
        !corrupt_stage_path.exists(),
        "rejected candidate left a private stage"
    );
    assert_eq!(store.commits.load(Ordering::Acquire), 0);
    assert_eq!(stage_budget.available_bytes(), stage_limit);
    let reference = store.reference_for(REFERENCE_KEY, REFERENCE_VERSION)?;
    assert!(
        disk.get(&DiskReferenceStore::reference_key(&reference))
            .await
            .map_err(io::Error::other)?
            .is_none(),
        "corrupt candidate reached the committed disk tier"
    );

    let deadline = Instant::now() + CASE_TIMEOUT;
    let winner_fill = spawn_fill(REFERENCE_KEY, "/reference-verified", deadline);
    send_reference_response::<C>(C::server(&mut fixture), expected.clone(), deadline)
        .await
        .map_err(io::Error::other)?;
    let winner = winner_fill
        .await
        .map_err(io::Error::other)?
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("verified reference winner returned a miss"))?;
    let winner_stage_path = stage_path_rx.try_recv()?;
    assert_eq!(winner.bytes_written(), LARGE_REFERENCE_BYTES as u64);
    assert!(winner_stage_path.exists());
    assert_eq!(
        tokio::fs::read(&winner_stage_path).await?,
        expected,
        "the verified disk stage does not contain the peer bytes"
    );
    assert_eq!(store.commits.load(Ordering::Acquire), 1);
    assert_eq!(
        stage_budget.available_bytes(),
        stage_limit - LARGE_REFERENCE_BYTES
    );
    drop(winner);
    assert!(
        !winner_stage_path.exists(),
        "winning private stage survived drop"
    );
    assert_eq!(stage_budget.available_bytes(), stage_limit);

    let mut source_calls = 0;
    let follower = coordinator
        .get_or_fill(
            store.as_ref(),
            REFERENCE_KEY,
            REFERENCE_VERSION,
            LARGE_REFERENCE_BYTES as u64,
            Duration::from_secs(10),
            Instant::now() + CASE_TIMEOUT,
            || ReferenceDigestVerifier::new(&expected),
            || {
                source_calls += 1;
                async { Ok::<Option<ReferenceReader>, io::Error>(None) }
            },
        )
        .await
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("published reference follower returned a miss"))?;
    let follower_stage_path = stage_path_rx.try_recv()?;
    assert_eq!(source_calls, 0);
    assert_eq!(store.opens.load(Ordering::Acquire), 1);
    assert_eq!(follower.bytes_written(), LARGE_REFERENCE_BYTES as u64);
    assert_eq!(tokio::fs::read(&follower_stage_path).await?, expected);
    assert_eq!(
        stage_budget.available_bytes(),
        stage_limit - LARGE_REFERENCE_BYTES
    );
    drop(follower);
    assert!(
        !follower_stage_path.exists(),
        "follower private stage survived drop"
    );
    assert_eq!(stage_budget.available_bytes(), stage_limit);

    let deadline = Instant::now() + CASE_TIMEOUT;
    let cancel_fill = spawn_fill(CANCELLED_REFERENCE_KEY, "/reference-cancelled", deadline);
    let stream = C::accept(C::server(&mut fixture), deadline)
        .await
        .map_err(io::Error::other)?;
    let (mut send, mut recv) = C::split_server(stream);
    require_empty_request::<C>(&mut recv, deadline)
        .await
        .map_err(io::Error::other)?;
    C::send_response(&mut send, deadline)
        .await
        .map_err(io::Error::other)?;
    C::send_chunk(
        &mut send,
        Bytes::from(vec![b'p'; STAGE_PREFIX_BYTES]),
        deadline,
    )
    .await
    .map_err(io::Error::other)?;
    C::send_chunk(&mut send, Bytes::from_static(b"x"), deadline)
        .await
        .map_err(io::Error::other)?;
    tokio::time::timeout(CASE_TIMEOUT, cancel_stage_entered.notified())
        .await
        .map_err(io::Error::other)?;
    let cancelled_stage_path = stage_path_rx.try_recv()?;
    assert!(cancelled_stage_path.exists());
    assert_eq!(
        tokio::fs::metadata(&cancelled_stage_path).await?.len(),
        STAGE_PREFIX_BYTES as u64
    );
    assert_eq!(
        stage_budget.available_bytes(),
        stage_limit - LARGE_REFERENCE_BYTES
    );
    let partial_snapshot = ledger.snapshot();
    assert_eq!(partial_snapshot.streams, 1);
    assert_eq!(partial_snapshot.staging_files, 1);
    assert_eq!(partial_snapshot.body_bytes, LARGE_REFERENCE_BYTES);
    assert_eq!(partial_snapshot.reservations, 1);

    cancel_fill.abort();
    let cancelled_result = cancel_fill.await;
    assert!(matches!(cancelled_result, Err(error) if error.is_cancelled()));
    let reset = C::observe_response_reset(&mut send, Instant::now() + CASE_TIMEOUT)
        .await
        .expect_err("cancelled reference transfer must reset its peer stream");
    assert!(
        C::is_cancelled(&reset),
        "unexpected reference reset: {reset}"
    );
    tokio::time::timeout(CASE_TIMEOUT, async {
        while !ledger.snapshot().is_baseline() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(io::Error::other)?;
    assert!(
        !cancelled_stage_path.exists(),
        "cancelled private stage survived"
    );
    assert_eq!(stage_budget.available_bytes(), stage_limit);
    assert_eq!(store.commits.load(Ordering::Acquire), 1);
    let cancelled_reference = store.reference_for(CANCELLED_REFERENCE_KEY, REFERENCE_VERSION)?;
    assert!(
        disk.get(&DiskReferenceStore::reference_key(&cancelled_reference))
            .await
            .map_err(io::Error::other)?
            .is_none(),
        "cancelled partial stage reached the committed disk tier"
    );

    // Re-acquire through the real bounded wait path as the cancelled lease expires.
    let absent = coordinator
        .get_or_fill(
            store.as_ref(),
            CANCELLED_REFERENCE_KEY,
            REFERENCE_VERSION,
            LARGE_REFERENCE_BYTES as u64,
            Duration::from_secs(10),
            Instant::now() + CASE_TIMEOUT,
            || ReferenceDigestVerifier::new(&expected),
            || {
                source_calls += 1;
                async { Ok::<Option<ReferenceReader>, io::Error>(None) }
            },
        )
        .await
        .map_err(io::Error::other)?;
    assert!(
        absent.is_none(),
        "cancelled leader published a stale reference"
    );
    assert_eq!(source_calls, 1);
    assert_eq!(store.commits.load(Ordering::Acquire), 1);
    assert_eq!(stage_budget.available_bytes(), stage_limit);

    drop(store);
    Arc::try_unwrap(disk)
        .map_err(|_| io::Error::other("reference disk store still has a live owner"))?
        .close()
        .await
        .map_err(io::Error::other)?;
    C::shutdown(fixture).await;
    Ok(())
}
