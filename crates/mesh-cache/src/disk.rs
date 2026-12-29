//! Bounded filesystem-backed byte storage.
//!
//! The worker thread is the only owner of the index. Requests cross a bounded
//! Tokio channel, so filesystem work and queued write payloads have explicit
//! limits. Each committed value is an immutable record promoted by renaming a
//! synced private staging file within the same directory.

use crate::{
    admission::{Reservation, TierBudget},
    store::{Hit, Observation, Store},
};
use bytes::Bytes;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};

const MAGIC: &[u8; 8] = b"MCACHE01";
const HEADER_LEN: usize = 8 + 4 + 8 + 8 + 8 + 32;
const PRIVATE_DIR: &str = "mesh-cache-v1";
const OBJECT_DIR: &str = "objects";
const LOCK_FILE: &str = "writer.lock";
static FILE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Hash and verify a record's key, value and expiry metadata.
///
/// Implementations must return a stable 32-byte digest. The default is an
/// unkeyed SHA-256 checksum, which detects accidental corruption and is not an
/// authenticity check against a writer that can modify this private store.
pub trait IntegrityProvider: Send + Sync + 'static {
    fn digest(
        &self,
        key: &[u8],
        value: &[u8],
        expires_unix_ms: u64,
        created_unix_ms: u64,
    ) -> [u8; 32];

    fn verify(
        &self,
        key: &[u8],
        value: &[u8],
        expires_unix_ms: u64,
        created_unix_ms: u64,
        expected: &[u8; 32],
    ) -> bool {
        self.digest(key, value, expires_unix_ms, created_unix_ms) == *expected
    }
}

/// SHA-256 integrity provider used by default.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sha256Integrity;

impl IntegrityProvider for Sha256Integrity {
    fn digest(
        &self,
        key: &[u8],
        value: &[u8],
        expires_unix_ms: u64,
        created_unix_ms: u64,
    ) -> [u8; 32] {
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

/// Filesystem and queue bounds for a [`DiskStore`].
pub struct DiskStoreConfig {
    /// A dedicated parent directory. The store creates a private child here.
    pub root: PathBuf,
    /// Persistent record bytes and entry count, including record headers.
    pub disk_budget: Arc<TierBudget>,
    /// Bytes returned from reads. A charge remains until the last `Bytes`
    /// clone is dropped.
    pub memory_budget: Arc<TierBudget>,
    /// Largest binary key accepted by the store.
    pub max_key_bytes: usize,
    /// Largest value accepted by the store.
    pub max_value_bytes: usize,
    /// Number of commands that may wait for the single filesystem worker.
    pub command_capacity: usize,
    /// Maximum filesystem directory entries inspected at startup.
    pub max_reconcile_files: usize,
    /// Maximum combined bytes read while validating records at startup.
    pub max_reconcile_bytes: usize,
    /// Provider used to detect modified or truncated records.
    pub integrity: Arc<dyn IntegrityProvider>,
}

impl fmt::Debug for DiskStoreConfig {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("DiskStoreConfig")
            .field("root", &self.root)
            .field("max_key_bytes", &self.max_key_bytes)
            .field("max_value_bytes", &self.max_value_bytes)
            .field("command_capacity", &self.command_capacity)
            .field("max_reconcile_files", &self.max_reconcile_files)
            .field("max_reconcile_bytes", &self.max_reconcile_bytes)
            .finish_non_exhaustive()
    }
}

impl DiskStoreConfig {
    /// Construct a store with conservative queue and reconciliation limits.
    pub fn new(
        root: impl Into<PathBuf>,
        disk_budget: Arc<TierBudget>,
        memory_budget: Arc<TierBudget>,
    ) -> Self {
        Self {
            root: root.into(),
            disk_budget,
            memory_budget,
            max_key_bytes: 16 * 1024,
            max_value_bytes: 64 * 1024 * 1024,
            command_capacity: 32,
            max_reconcile_files: 4096,
            max_reconcile_bytes: 256 * 1024 * 1024,
            integrity: Arc::new(Sha256Integrity),
        }
    }
}

/// Filesystem store errors.
#[derive(Debug)]
pub enum DiskError {
    /// Zero bounds or incompatible record limits were supplied.
    InvalidConfig,
    /// The key exceeds `max_key_bytes`.
    KeyTooLarge,
    /// A key already exists with different immutable bytes.
    Conflict,
    /// A key and value exceed `max_value_bytes` or the disk budget.
    ValueTooLarge,
    /// A write could not reserve byte, entry, memory or free-disk capacity.
    Capacity,
    /// The requested TTL cannot be represented by the wall clock or monotonic
    /// clock.
    InvalidExpiry,
    /// The configured store directory is already owned by another store.
    AlreadyOpen,
    /// A record failed its structural or configured integrity check.
    Corrupt,
    /// Startup encountered more entries or bytes than its configured scan cap.
    ReconcileLimit,
    /// The worker thread or request channel has stopped.
    Closed,
    /// Filesystem operation failed.
    Io(io::Error),
}

impl fmt::Display for DiskError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::InvalidConfig => "disk store limits must be nonzero and representable",
            Self::KeyTooLarge => "disk store key exceeds its configured limit",
            Self::Conflict => "disk store key is already bound to different immutable bytes",
            Self::ValueTooLarge => "disk store value exceeds its configured limit",
            Self::Capacity => "disk store admission limit was reached",
            Self::InvalidExpiry => "disk store TTL exceeds the local clock range",
            Self::AlreadyOpen => "disk store directory is already open",
            Self::Corrupt => "disk store record failed its integrity check",
            Self::ReconcileLimit => "disk store startup reconciliation limit was reached",
            Self::Closed => "disk store worker is closed",
            Self::Io(_) => "disk store filesystem operation failed",
        })
    }
}

impl std::error::Error for DiskError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for DiskError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// A pinned point-in-time read. Its value owns a memory reservation and keeps
/// the committed file reserved until every clone of that value is dropped.
pub struct PinnedEntry {
    hit: Hit,
    pin: Arc<FileLease>,
}

impl PinnedEntry {
    /// The copied value and its original local expiry deadline.
    pub fn hit(&self) -> &Hit {
        &self.hit
    }

    /// Consume the pin wrapper. The returned bytes continue holding both the
    /// memory reservation and the file pin for as long as they are retained.
    pub fn into_hit(self) -> Hit {
        self.hit.clone()
    }
}

impl fmt::Debug for PinnedEntry {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("PinnedEntry")
            .field("value_bytes", &self.hit.value.len())
            .field("expires_at", &self.hit.expires_at)
            .finish_non_exhaustive()
    }
}

/// Bounded immutable filesystem store implementing [`Store`].
///
/// Construct it with [`DiskStore::open`]. The directory has one writer at a
/// time and is reconciled before requests are accepted. The worker performs
/// blocking filesystem operations on a dedicated thread rather than on an
/// async runtime worker.
pub struct DiskStore {
    sender: mpsc::Sender<Command>,
    worker: Option<JoinHandle<()>>,
    data_dir: PathBuf,
    max_key_bytes: usize,
    max_value_bytes: usize,
    memory_budget: Arc<TierBudget>,
}

impl fmt::Debug for DiskStore {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("DiskStore")
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

impl DiskStore {
    /// Open or create a store and reconcile its bounded on-disk namespace.
    ///
    /// Existing files use `disk_budget.try_restore_existing`, because the
    /// filesystem's current free-space reading already includes their bytes.
    pub async fn open(config: DiskStoreConfig) -> Result<Self, DiskError> {
        validate_config(&config)?;
        let max_key_bytes = config.max_key_bytes;
        let max_value_bytes = config.max_value_bytes;
        let memory_budget = Arc::clone(&config.memory_budget);
        let command_capacity = config.command_capacity;
        let (actor, data_dir) = tokio::task::spawn_blocking(move || {
            let data_dir = prepare_data_dir(&config.root)?;
            let lock = acquire_store_lock(&data_dir)?;
            let actor = Actor::reconcile(config, data_dir.clone(), lock)?;
            Ok::<_, DiskError>((actor, data_dir))
        })
        .await
        .map_err(|_| DiskError::Closed)??;
        let (sender, receiver) = mpsc::channel(command_capacity);
        let worker = thread::Builder::new()
            .name("mesh-cache-disk".into())
            .spawn(move || actor.run(receiver))
            .map_err(DiskError::Io)?;
        Ok(Self {
            sender,
            worker: Some(worker),
            data_dir,
            max_key_bytes,
            max_value_bytes,
            memory_budget,
        })
    }

    /// The private directory containing staging and committed files.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Read an entry while explicitly keeping its committed file pinned.
    pub async fn get_pinned(&self, key: &[u8]) -> Result<Option<PinnedEntry>, DiskError> {
        if key.len() > self.max_key_bytes {
            return Err(DiskError::KeyTooLarge);
        }
        let permit = self.sender.reserve().await.map_err(|_| DiskError::Closed)?;
        let key_memory = self
            .memory_budget
            .try_admit(key.len())
            .ok_or(DiskError::Capacity)?;
        let key = copy_bytes(key)?;
        let (reply, response) = oneshot::channel();
        permit.send(Command::Get {
            key,
            _key_memory: key_memory,
            reply,
        });
        let (hit, pin) = response.await.map_err(|_| DiskError::Closed)??;
        Ok(hit.zip(pin).map(|(hit, pin)| PinnedEntry { hit, pin }))
    }

    async fn invalidate_key(
        &self,
        key: &[u8],
        current: Option<Arc<FileLease>>,
    ) -> Result<(), DiskError> {
        if key.len() > self.max_key_bytes {
            return Ok(());
        }
        let permit = self.sender.reserve().await.map_err(|_| DiskError::Closed)?;
        let key_memory = self
            .memory_budget
            .try_admit(key.len())
            .ok_or(DiskError::Capacity)?;
        let key = copy_bytes(key)?;
        let (reply, response) = oneshot::channel();
        permit.send(Command::Invalidate {
            key,
            current,
            _key_memory: key_memory,
            reply,
        });
        response.await.map_err(|_| DiskError::Closed)?
    }

    /// Snapshot bounded worker accounting for diagnostics and tests.
    pub async fn stats(&self) -> Result<DiskStoreStats, DiskError> {
        let (reply, response) = oneshot::channel();
        self.sender
            .send(Command::Stats { reply })
            .await
            .map_err(|_| DiskError::Closed)?;
        response.await.map_err(|_| DiskError::Closed)
    }

    /// Stop the worker and wait for its directory lock to be released.
    /// Existing pinned values keep their files and directory lock alive.
    pub async fn close(mut self) -> Result<(), DiskError> {
        let (reply, response) = oneshot::channel();
        self.sender
            .send(Command::Shutdown { reply })
            .await
            .map_err(|_| DiskError::Closed)?;
        response.await.map_err(|_| DiskError::Closed)?;
        drop(self.sender);
        if let Some(worker) = self.worker.take() {
            tokio::task::spawn_blocking(move || worker.join())
                .await
                .map_err(|_| DiskError::Closed)?
                .map_err(|_| DiskError::Closed)?;
        }
        Ok(())
    }
}

impl Store for DiskStore {
    const COMPACT_HITS: bool = true;
    type Error = DiskError;

    async fn get(&self, key: &[u8]) -> Result<Option<Hit>, Self::Error> {
        Ok(self.get_pinned(key).await?.map(PinnedEntry::into_hit))
    }

    async fn put(&self, key: &[u8], value: &[u8], ttl: Duration) -> Result<(), Self::Error> {
        // Time waiting for admission also consumes the original TTL.
        let started = std::time::Instant::now();
        if key.len() > self.max_key_bytes {
            return Err(DiskError::KeyTooLarge);
        }
        if value.len() > self.max_value_bytes {
            return Err(DiskError::ValueTooLarge);
        }
        let permit = self.sender.reserve().await.map_err(|_| DiskError::Closed)?;
        let message_bytes = key
            .len()
            .checked_add(value.len())
            .ok_or(DiskError::Capacity)?;
        let message_memory = self
            .memory_budget
            .try_admit(message_bytes)
            .ok_or(DiskError::Capacity)?;
        let owned_key = copy_bytes(key)?;
        let owned_value = copy_bytes(value)?;
        let (reply, response) = oneshot::channel();
        permit.send(Command::Put {
            key: owned_key,
            value: owned_value,
            _message_memory: message_memory,
            started,
            ttl,
            reply,
        });
        response.await.map_err(|_| DiskError::Closed)?
    }

    async fn invalidate(&self, key: &[u8]) -> Result<(), Self::Error> {
        self.invalidate_key(key, None).await
    }

    async fn observe(&self, key: &[u8]) -> Result<Option<Observation>, Self::Error> {
        Ok(self.get_pinned(key).await?.map(|entry| {
            let mut observation = Observation::from(entry.hit);
            observation.identity = Some(entry.pin);
            observation
        }))
    }

    async fn invalidate_observed(
        &self,
        key: &[u8],
        observed: &Observation,
    ) -> Result<(), Self::Error> {
        let Some(entry) = observed
            .identity
            .as_ref()
            .and_then(|identity| Arc::clone(identity).downcast::<FileLease>().ok())
        else {
            return Ok(());
        };
        self.invalidate_key(key, Some(entry)).await
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskStoreStats {
    pub entries: usize,
    pub retired_files: usize,
    pub stored_bytes: usize,
}

type GetResult = Result<(Option<Hit>, Option<Arc<FileLease>>), DiskError>;
type GetReply = oneshot::Sender<GetResult>;

enum Command {
    Get {
        key: Vec<u8>,
        _key_memory: Reservation,
        reply: GetReply,
    },
    Put {
        key: Vec<u8>,
        value: Vec<u8>,
        _message_memory: Reservation,
        started: std::time::Instant,
        ttl: Duration,
        reply: oneshot::Sender<Result<(), DiskError>>,
    },
    Invalidate {
        key: Vec<u8>,
        current: Option<Arc<FileLease>>,
        _key_memory: Reservation,
        reply: oneshot::Sender<Result<(), DiskError>>,
    },
    Stats {
        reply: oneshot::Sender<DiskStoreStats>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

struct Actor {
    config: DiskStoreConfig,
    data_dir: PathBuf,
    store_lock: Arc<File>,
    entries: HashMap<Vec<u8>, Entry>,
    order: VecDeque<Vec<u8>>,
    retired: Vec<Arc<FileLease>>,
}

struct Entry {
    expires_unix_ms: u64,
    created_unix_ms: u64,
    serialized_bytes: usize,
    lease: Arc<FileLease>,
}

struct FileLease {
    path: PathBuf,
    retired: std::sync::atomic::AtomicBool,
    _reservation: Arc<Reservation>,
    _store_lock: Arc<File>,
}

impl Drop for FileLease {
    fn drop(&mut self) {
        if self.retired.load(Ordering::Acquire) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

struct ChargedValue {
    bytes: Box<[u8]>,
    _memory: Reservation,
    _pin: Arc<FileLease>,
}

impl AsRef<[u8]> for ChargedValue {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

struct Candidate {
    key: Vec<u8>,
    path: PathBuf,
    expires_unix_ms: u64,
    created_unix_ms: u64,
    serialized_bytes: usize,
}

struct Record {
    key: Vec<u8>,
    value: Vec<u8>,
    expires_unix_ms: u64,
    created_unix_ms: u64,
    serialized_bytes: usize,
}

impl Actor {
    fn reconcile(
        config: DiskStoreConfig,
        data_dir: PathBuf,
        store_lock: Arc<File>,
    ) -> Result<Self, DiskError> {
        let mut actor = Self {
            config,
            data_dir,
            store_lock,
            entries: HashMap::new(),
            order: VecDeque::new(),
            retired: Vec::new(),
        };
        actor.reconcile_files()?;
        Ok(actor)
    }

    fn run(mut self, mut receiver: mpsc::Receiver<Command>) {
        while let Some(command) = receiver.blocking_recv() {
            self.reap_retired();
            match command {
                Command::Get {
                    key,
                    _key_memory: _,
                    reply,
                } => {
                    if reply.is_closed() {
                        continue;
                    }
                    let result = self.get(&key);
                    let _ = reply.send(result);
                }
                Command::Put {
                    key,
                    value,
                    _message_memory: _,
                    started,
                    ttl,
                    reply,
                } => {
                    if reply.is_closed() {
                        continue;
                    }
                    let result = self.put(&key, &value, ttl, started, &reply);
                    let _ = reply.send(result);
                }
                Command::Invalidate {
                    key,
                    current,
                    _key_memory: _,
                    reply,
                } => {
                    if reply.is_closed() {
                        continue;
                    }
                    let remains_current = current.as_ref().is_none_or(|pin| {
                        self.entries
                            .get(&key)
                            .is_some_and(|entry| Arc::ptr_eq(pin, &entry.lease))
                    });
                    let result = if remains_current {
                        self.invalidate(&key)
                    } else {
                        Ok(())
                    };
                    let _ = reply.send(result);
                }
                Command::Stats { reply } => {
                    let _ = reply.send(self.stats());
                }
                Command::Shutdown { reply } => {
                    let _ = reply.send(());
                    return;
                }
            }
        }
    }

    fn reconcile_files(&mut self) -> Result<(), DiskError> {
        let mut candidates = Vec::new();
        let mut scanned = 0usize;
        let mut scanned_bytes = 0usize;
        let now_ms = unix_now_ms()?;
        for item in fs::read_dir(&self.data_dir)? {
            scanned = scanned.checked_add(1).ok_or(DiskError::ReconcileLimit)?;
            if scanned > self.config.max_reconcile_files {
                return Err(DiskError::ReconcileLimit);
            }
            let item = item?;
            let path = item.path();
            let name = item.file_name();
            let Some(name) = name.to_str() else {
                return Err(DiskError::Corrupt);
            };
            if valid_stage_name(name) {
                remove_untrusted_file(&path)?;
                continue;
            }
            if !name.starts_with("entry-") || !name.ends_with(".bin") {
                return Err(DiskError::Corrupt);
            }
            let file_type = item.file_type()?;
            if !file_type.is_file() {
                remove_untrusted_file(&path)?;
                continue;
            }
            let metadata = item.metadata()?;
            let length = usize::try_from(metadata.len()).map_err(|_| DiskError::ReconcileLimit)?;
            scanned_bytes = scanned_bytes
                .checked_add(length)
                .filter(|total| *total <= self.config.max_reconcile_bytes)
                .ok_or(DiskError::ReconcileLimit)?;
            match read_record_inner(
                &path,
                self.config.max_key_bytes,
                self.config.max_value_bytes,
                self.config.integrity.as_ref(),
                |bytes| {
                    self.config
                        .memory_budget
                        .try_admit(bytes)
                        .map(Some)
                        .ok_or(DiskError::Capacity)
                },
            ) {
                Ok((record, _read_memory)) if record.expires_unix_ms > now_ms => {
                    let file_key = expected_name_key(name)?;
                    if file_key != key_hash(&record.key) {
                        remove_untrusted_file(&path)?;
                        continue;
                    }
                    candidates.try_reserve(1).map_err(|_| DiskError::Capacity)?;
                    candidates.push(Candidate {
                        key: record.key,
                        path,
                        expires_unix_ms: record.expires_unix_ms,
                        created_unix_ms: record.created_unix_ms,
                        serialized_bytes: record.serialized_bytes,
                    });
                }
                Ok(_) | Err(DiskError::Corrupt) => remove_untrusted_file(&path)?,
                Err(error) => return Err(error),
            }
        }

        candidates.sort_by(|left, right| {
            right
                .created_unix_ms
                .cmp(&left.created_unix_ms)
                .then_with(|| left.path.cmp(&right.path))
        });
        for candidate in candidates {
            if self.entries.contains_key(&candidate.key) {
                remove_untrusted_file(&candidate.path)?;
                continue;
            }
            let Some(reservation) = self
                .config
                .disk_budget
                .try_restore_existing(candidate.serialized_bytes)
            else {
                remove_untrusted_file(&candidate.path)?;
                continue;
            };
            self.entries
                .try_reserve(1)
                .map_err(|_| DiskError::Capacity)?;
            let lease = Arc::new(FileLease {
                path: candidate.path,
                retired: std::sync::atomic::AtomicBool::new(false),
                _reservation: Arc::new(reservation),
                _store_lock: Arc::clone(&self.store_lock),
            });
            self.entries.insert(
                candidate.key,
                Entry {
                    expires_unix_ms: candidate.expires_unix_ms,
                    created_unix_ms: candidate.created_unix_ms,
                    serialized_bytes: candidate.serialized_bytes,
                    lease,
                },
            );
        }
        let mut restored_order = Vec::new();
        restored_order
            .try_reserve_exact(self.entries.len())
            .map_err(|_| DiskError::Capacity)?;
        for (key, entry) in &self.entries {
            restored_order.push((entry.created_unix_ms, key.clone()));
        }
        restored_order
            .sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
        self.order = restored_order.into_iter().map(|(_, key)| key).collect();
        Ok(())
    }

    fn get(&mut self, key: &[u8]) -> Result<(Option<Hit>, Option<Arc<FileLease>>), DiskError> {
        let now_ms = unix_now_ms()?;
        let Some(entry) = self.entries.get(key) else {
            return Ok((None, None));
        };
        if entry.expires_unix_ms <= now_ms {
            self.remove_key(key);
            return Ok((None, None));
        }
        let pin = Arc::clone(&entry.lease);
        let (record, mut memory) = match read_record_inner(
            &pin.path,
            self.config.max_key_bytes,
            self.config.max_value_bytes,
            self.config.integrity.as_ref(),
            |bytes| {
                self.config
                    .memory_budget
                    .try_admit(bytes)
                    .map(Some)
                    .ok_or(DiskError::Capacity)
            },
        ) {
            Ok((record, Some(memory)))
                if record.key == key && record.expires_unix_ms == entry.expires_unix_ms =>
            {
                (record, memory)
            }
            Ok(_) | Err(DiskError::Corrupt) => {
                self.remove_key(key);
                return Err(DiskError::Corrupt);
            }
            Err(error) => return Err(error),
        };
        let read_finished_ms = unix_now_ms()?;
        if record.expires_unix_ms <= read_finished_ms {
            self.remove_key(key);
            return Ok((None, None));
        }
        let remaining =
            Duration::from_millis(record.expires_unix_ms.saturating_sub(read_finished_ms));
        let Some(expires_at) = Instant::now().checked_add(remaining) else {
            return Err(DiskError::InvalidExpiry);
        };
        memory.shrink_to(record.value.len());
        let value = Bytes::from_owner(ChargedValue {
            bytes: record.value.into_boxed_slice(),
            _memory: memory,
            _pin: Arc::clone(&pin),
        });
        Ok((Some(Hit { value, expires_at }), Some(pin)))
    }

    fn put(
        &mut self,
        key: &[u8],
        value: &[u8],
        ttl: Duration,
        started: std::time::Instant,
        reply: &oneshot::Sender<Result<(), DiskError>>,
    ) -> Result<(), DiskError> {
        if key.len() > self.config.max_key_bytes {
            return Err(DiskError::KeyTooLarge);
        }
        if value.len() > self.config.max_value_bytes {
            return Err(DiskError::ValueTooLarge);
        }
        let remaining_ttl = ttl.saturating_sub(started.elapsed());
        if remaining_ttl < Duration::from_millis(1) {
            self.remove_key(key);
            return Ok(());
        }
        let now = SystemTime::now();
        let expires = now
            .checked_add(remaining_ttl)
            .ok_or(DiskError::InvalidExpiry)?;
        let now_ms = system_time_ms(now)?;
        let expires_ms = system_time_ms(expires)?;
        let serialized_bytes =
            record_len(key.len(), value.len()).ok_or(DiskError::ValueTooLarge)?;
        if serialized_bytes
            > self
                .config
                .max_value_bytes
                .saturating_add(HEADER_LEN)
                .saturating_add(self.config.max_key_bytes)
        {
            return Err(DiskError::ValueTooLarge);
        }

        if let Some(existing) = self.entries.get(key) {
            if existing.expires_unix_ms > now_ms {
                let path = existing.lease.path.clone();
                let (record, _temporary_memory) = read_record_inner(
                    &path,
                    self.config.max_key_bytes,
                    self.config.max_value_bytes,
                    self.config.integrity.as_ref(),
                    |bytes| {
                        self.config
                            .memory_budget
                            .try_admit(bytes)
                            .map(Some)
                            .ok_or(DiskError::Capacity)
                    },
                )?;
                if record.key != key {
                    self.remove_key(key);
                    return Err(DiskError::Corrupt);
                }
                return if record.value == value {
                    Ok(())
                } else {
                    Err(DiskError::Conflict)
                };
            }
            self.remove_key(key);
        }

        self.entries
            .try_reserve(1)
            .map_err(|_| DiskError::Capacity)?;
        self.order.try_reserve(1).map_err(|_| DiskError::Capacity)?;

        let reservation = self.reserve_for_write(key, serialized_bytes)?;
        let created_ms = now_ms;
        let stage_path = unique_path(&self.data_dir, "stage", "tmp", key)?;
        let mut stage = StagingFile::create(stage_path, Arc::clone(&self.store_lock))?;
        let write_result = (|| -> Result<(), DiskError> {
            stage.file.write_all(&encode_header(
                key.len(),
                value.len(),
                expires_ms,
                created_ms,
                [0; 32],
            ))?;
            stage.file.write_all(key)?;
            stage.file.write_all(value)?;
            Ok(())
        })();
        if let Err(error) = write_result {
            stage.cleanup();
            return Err(error);
        }
        let digest = self
            .config
            .integrity
            .digest(key, value, expires_ms, created_ms);
        if reply.is_closed() {
            stage.cleanup();
            return Ok(());
        }
        let record = encode_header(key.len(), value.len(), expires_ms, created_ms, digest);
        let write_result = (|| -> Result<(), DiskError> {
            stage.file.seek(SeekFrom::Start(0))?;
            stage.file.write_all(&record)?;
            stage.file.sync_all()?;
            Ok(())
        })();
        if let Err(error) = write_result {
            stage.cleanup();
            return Err(error);
        }
        if reply.is_closed() {
            stage.cleanup();
            return Ok(());
        }

        let destination = unique_path(&self.data_dir, "entry", "bin", key)?;
        stage.promote(&destination)?;
        let mut reservation = reservation;
        reservation.commit();
        // The map swap follows the atomic rename. Even if a later directory
        // sync fails, readers see either complete record, and the operation may
        // already have committed as allowed by Store's mutation contract.
        let lease = Arc::new(FileLease {
            path: destination,
            retired: std::sync::atomic::AtomicBool::new(false),
            _reservation: Arc::new(reservation),
            _store_lock: Arc::clone(&self.store_lock),
        });
        let entry = Entry {
            expires_unix_ms: expires_ms,
            created_unix_ms: created_ms,
            serialized_bytes,
            lease,
        };
        self.entries.insert(key.to_vec(), entry);
        self.order.push_back(key.to_vec());
        sync_directory(&self.data_dir)?;
        Ok(())
    }

    fn reserve_for_write(
        &mut self,
        key: &[u8],
        serialized_bytes: usize,
    ) -> Result<Reservation, DiskError> {
        if serialized_bytes > self.config.disk_budget.byte_limit()
            || self.config.disk_budget.entry_limit() == 0
        {
            return Err(DiskError::Capacity);
        }
        if let Some(reservation) = self.config.disk_budget.try_admit(serialized_bytes) {
            return Ok(reservation);
        }
        self.evict_expired()?;
        if let Some(reservation) = self.config.disk_budget.try_admit(serialized_bytes) {
            return Ok(reservation);
        }
        while self.evict_one_unpinned(Some(key)) {
            if let Some(reservation) = self.config.disk_budget.try_admit(serialized_bytes) {
                return Ok(reservation);
            }
        }
        Err(DiskError::Capacity)
    }

    fn invalidate(&mut self, key: &[u8]) -> Result<(), DiskError> {
        self.remove_key(key);
        self.reap_retired();
        Ok(())
    }

    fn remove_key(&mut self, key: &[u8]) {
        if let Some(entry) = self.entries.remove(key) {
            self.order.retain(|ordered| ordered.as_slice() != key);
            self.retire(entry.lease);
        }
    }

    fn retire(&mut self, lease: Arc<FileLease>) {
        lease.retired.store(true, Ordering::Release);
        self.retired.push(lease);
        self.reap_retired();
    }

    fn reap_retired(&mut self) {
        let mut index = 0;
        while index < self.retired.len() {
            if Arc::strong_count(&self.retired[index]) == 1 {
                let path = &self.retired[index].path;
                let removed = match fs::remove_file(path) {
                    Ok(()) => true,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => true,
                    Err(_) => false,
                };
                if removed {
                    self.retired.swap_remove(index);
                    continue;
                }
            }
            index += 1;
        }
    }

    fn evict_expired(&mut self) -> Result<(), DiskError> {
        let now_ms = unix_now_ms()?;
        let expired: Vec<Vec<u8>> = self
            .entries
            .iter()
            .filter(|(_, entry)| {
                entry.expires_unix_ms <= now_ms && Arc::strong_count(&entry.lease) == 1
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            self.remove_key(&key);
        }
        Ok(())
    }

    fn evict_one_unpinned(&mut self, except: Option<&[u8]>) -> bool {
        let candidate = self.order.iter().find_map(|key| {
            if except.is_some_and(|excluded| excluded == key.as_slice()) {
                return None;
            }
            self.entries
                .get(key)
                .filter(|entry| Arc::strong_count(&entry.lease) == 1)
                .map(|_| key.clone())
        });
        if let Some(key) = candidate {
            self.remove_key(&key);
            self.reap_retired();
            true
        } else {
            false
        }
    }

    fn stats(&self) -> DiskStoreStats {
        DiskStoreStats {
            entries: self.entries.len(),
            retired_files: self.retired.len(),
            stored_bytes: self
                .entries
                .values()
                .map(|entry| entry.serialized_bytes)
                .sum::<usize>()
                .saturating_add(
                    self.retired
                        .iter()
                        .map(|lease| lease._reservation.bytes())
                        .sum(),
                ),
        }
    }
}

struct StagingFile {
    path: PathBuf,
    file: File,
    _store_lock: Arc<File>,
    promoted: bool,
}

impl StagingFile {
    fn create(path: PathBuf, store_lock: Arc<File>) -> Result<Self, DiskError> {
        let file = private_file(&path)?;
        Ok(Self {
            path,
            file,
            _store_lock: store_lock,
            promoted: false,
        })
    }

    fn promote(&mut self, destination: &Path) -> Result<(), DiskError> {
        self.file.sync_all()?;
        fs::rename(&self.path, destination)?;
        self.promoted = true;
        Ok(())
    }

    fn cleanup(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl Drop for StagingFile {
    fn drop(&mut self) {
        if !self.promoted {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn validate_config(config: &DiskStoreConfig) -> Result<(), DiskError> {
    if config.root.as_os_str().is_empty()
        || config.max_key_bytes == 0
        || config.max_value_bytes == 0
        || config.command_capacity == 0
        || config.max_reconcile_files == 0
        || config.max_reconcile_bytes < HEADER_LEN
        || u32::try_from(config.max_key_bytes).is_err()
    {
        return Err(DiskError::InvalidConfig);
    }
    record_len(config.max_key_bytes, config.max_value_bytes).ok_or(DiskError::InvalidConfig)?;
    Ok(())
}

fn prepare_data_dir(root: &Path) -> Result<PathBuf, DiskError> {
    fs::create_dir_all(root)?;
    let canonical_root = fs::canonicalize(root)?;
    let private = canonical_root.join(PRIVATE_DIR);
    create_private_dir(&private)?;
    let data = private.join(OBJECT_DIR);
    create_private_dir(&data)?;
    Ok(data)
}

fn create_private_dir(path: &Path) -> Result<(), DiskError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(DiskError::InvalidConfig);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                builder.create(path)?;
            }
            #[cfg(not(unix))]
            fs::create_dir(path)?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

fn acquire_store_lock(data_dir: &Path) -> Result<Arc<File>, DiskError> {
    let lock_path = data_dir
        .parent()
        .ok_or(DiskError::InvalidConfig)?
        .join(LOCK_FILE);
    let file = private_file_or_existing(&lock_path)?;
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => return Err(DiskError::AlreadyOpen),
        Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
    }
    Ok(Arc::new(file))
}

fn private_file(path: &Path) -> Result<File, DiskError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(DiskError::Io)
}

fn private_file_or_existing(path: &Path) -> Result<File, DiskError> {
    match private_file(path) {
        Ok(file) => Ok(file),
        Err(DiskError::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path)?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(DiskError::InvalidConfig);
            }
            let mut options = OpenOptions::new();
            options.read(true).write(true);
            options.open(path).map_err(DiskError::Io)
        }
        Err(error) => Err(error),
    }
}

fn unique_path(dir: &Path, prefix: &str, suffix: &str, key: &[u8]) -> Result<PathBuf, DiskError> {
    let key_hash = hex(&key_hash(key));
    for _ in 0..128 {
        let sequence = FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| DiskError::InvalidExpiry)?
            .as_nanos();
        let name = if prefix == "entry" {
            format!(
                "entry-{key_hash}-{}-{time}-{sequence}.{suffix}",
                std::process::id()
            )
        } else {
            format!("stage-{}-{time}-{sequence}.{suffix}", std::process::id())
        };
        let path = dir.join(name);
        if fs::symlink_metadata(&path).is_err() {
            return Ok(path);
        }
    }
    Err(DiskError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not reserve a unique disk-store path",
    )))
}

fn expected_name_key(name: &str) -> Result<[u8; 32], DiskError> {
    let stem = name
        .strip_prefix("entry-")
        .and_then(|rest| rest.strip_suffix(".bin"))
        .ok_or(DiskError::Corrupt)?;
    let mut fields = stem.split('-');
    let digest = fields.next().ok_or(DiskError::Corrupt)?;
    let pid = fields.next().ok_or(DiskError::Corrupt)?;
    let created = fields.next().ok_or(DiskError::Corrupt)?;
    let sequence = fields.next().ok_or(DiskError::Corrupt)?;
    if fields.next().is_some()
        || pid.parse::<u32>().is_err()
        || created.parse::<u128>().is_err()
        || sequence.parse::<u64>().is_err()
    {
        return Err(DiskError::Corrupt);
    }
    parse_hex_32(digest).ok_or(DiskError::Corrupt)
}

fn valid_stage_name(name: &str) -> bool {
    let Some(stem) = name
        .strip_prefix("stage-")
        .and_then(|rest| rest.strip_suffix(".tmp"))
    else {
        return false;
    };
    let mut fields = stem.split('-');
    let valid = fields.next().is_some_and(|pid| pid.parse::<u32>().is_ok())
        && fields
            .next()
            .is_some_and(|time| time.parse::<u128>().is_ok())
        && fields
            .next()
            .is_some_and(|sequence| sequence.parse::<u64>().is_ok());
    valid && fields.next().is_none()
}

fn key_hash(key: &[u8]) -> [u8; 32] {
    Sha256::digest(key).into()
}

fn record_len(key_len: usize, value_len: usize) -> Option<usize> {
    HEADER_LEN.checked_add(key_len)?.checked_add(value_len)
}

fn encode_header(
    key_len: usize,
    value_len: usize,
    expires_unix_ms: u64,
    created_unix_ms: u64,
    digest: [u8; 32],
) -> [u8; HEADER_LEN] {
    let mut header = [0; HEADER_LEN];
    let mut offset = 0;
    header[offset..offset + MAGIC.len()].copy_from_slice(MAGIC);
    offset += MAGIC.len();
    header[offset..offset + 4].copy_from_slice(&(key_len as u32).to_le_bytes());
    offset += 4;
    header[offset..offset + 8].copy_from_slice(&(value_len as u64).to_le_bytes());
    offset += 8;
    header[offset..offset + 8].copy_from_slice(&expires_unix_ms.to_le_bytes());
    offset += 8;
    header[offset..offset + 8].copy_from_slice(&created_unix_ms.to_le_bytes());
    offset += 8;
    header[offset..offset + 32].copy_from_slice(&digest);
    header
}

fn read_record_inner(
    path: &Path,
    max_key_bytes: usize,
    max_value_bytes: usize,
    integrity: &dyn IntegrityProvider,
    reserve_value: impl FnOnce(usize) -> Result<Option<Reservation>, DiskError>,
) -> Result<(Record, Option<Reservation>), DiskError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(DiskError::Corrupt);
    }
    let metadata_len = usize::try_from(metadata.len()).map_err(|_| DiskError::Corrupt)?;
    if metadata_len < HEADER_LEN
        || metadata_len
            > HEADER_LEN
                .saturating_add(max_key_bytes)
                .saturating_add(max_value_bytes)
    {
        return Err(DiskError::Corrupt);
    }
    let mut file = File::open(path)?;
    let mut header = [0; HEADER_LEN];
    file.read_exact(&mut header).map_err(classify_read_error)?;
    if &header[..MAGIC.len()] != MAGIC {
        return Err(DiskError::Corrupt);
    }
    let mut offset = MAGIC.len();
    let key_len = u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap()) as usize;
    offset += 4;
    let value_len_u64 = u64::from_le_bytes(header[offset..offset + 8].try_into().unwrap());
    let value_len = usize::try_from(value_len_u64).map_err(|_| DiskError::Corrupt)?;
    offset += 8;
    let expires_unix_ms = u64::from_le_bytes(header[offset..offset + 8].try_into().unwrap());
    offset += 8;
    let created_unix_ms = u64::from_le_bytes(header[offset..offset + 8].try_into().unwrap());
    offset += 8;
    let digest: [u8; 32] = header[offset..offset + 32].try_into().unwrap();
    if key_len > max_key_bytes
        || value_len > max_value_bytes
        || record_len(key_len, value_len) != Some(metadata_len)
    {
        return Err(DiskError::Corrupt);
    }
    // Admit both buffers before making either allocation.
    let reservation = reserve_value(metadata_len - HEADER_LEN)?;
    let mut key = Vec::new();
    key.try_reserve_exact(key_len)
        .map_err(|_| DiskError::Capacity)?;
    key.resize(key_len, 0);
    file.read_exact(&mut key).map_err(classify_read_error)?;
    let mut value = Vec::new();
    value
        .try_reserve_exact(value_len)
        .map_err(|_| DiskError::Capacity)?;
    value.resize(value_len, 0);
    file.read_exact(&mut value).map_err(classify_read_error)?;
    if !integrity.verify(&key, &value, expires_unix_ms, created_unix_ms, &digest) {
        return Err(DiskError::Corrupt);
    }
    Ok((
        Record {
            key,
            value,
            expires_unix_ms,
            created_unix_ms,
            serialized_bytes: metadata_len,
        },
        reservation,
    ))
}

fn classify_read_error(error: io::Error) -> DiskError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        DiskError::Corrupt
    } else {
        DiskError::Io(error)
    }
}

fn remove_untrusted_file(path: &Path) -> Result<(), DiskError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn sync_directory(dir: &Path) -> Result<(), DiskError> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all().map_err(DiskError::Io)
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

fn system_time_ms(time: SystemTime) -> Result<u64, DiskError> {
    let duration = time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DiskError::InvalidExpiry)?;
    u64::try_from(duration.as_millis()).map_err(|_| DiskError::InvalidExpiry)
}

fn unix_now_ms() -> Result<u64, DiskError> {
    system_time_ms(SystemTime::now())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(DIGITS[(byte >> 4) as usize] as char);
        result.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    result
}

fn parse_hex_32(input: &str) -> Option<[u8; 32]> {
    if input.len() != 64 {
        return None;
    }
    let mut output = [0; 32];
    for (index, pair) in input.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        output[index] = (hex_value(pair[0])? << 4) | hex_value(pair[1])?;
    }
    Some(output)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn copy_bytes(input: &[u8]) -> Result<Vec<u8>, DiskError> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(input.len())
        .map_err(|_| DiskError::Capacity)?;
    copy.extend_from_slice(input);
    Ok(copy)
}
