use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::{
    AcquireOutcome, BackendError, BackendErrorKind, BackendFuture, BackendOperation,
    HolderAdvertisement, Lease, LeaseBackend, LeaseKey, LeaseToken, MAX_TTL, MAX_VALUE_BYTES,
    MIN_TTL, MutationOutcome, OperationCertainty, PublishedOutcome, PublishedValue,
};

const COMMAND_CAPACITY: usize = 64;
const MAX_TRACKED_KEYS: usize = 1_000_000;

/// Initialization error for the bounded in-memory backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InMemoryBackendInitError {
    ZeroCapacity,
    CapacityTooLarge,
    NoTokioRuntime,
}

impl fmt::Display for InMemoryBackendInitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ZeroCapacity => "in-memory backend capacity must be positive",
            Self::CapacityTooLarge => "in-memory backend capacity exceeds its limit",
            Self::NoTokioRuntime => "in-memory backend requires a running Tokio runtime",
        })
    }
}

impl Error for InMemoryBackendInitError {}

/// A single-owner actor backed implementation for tests and process-local use.
///
/// The actor queue has a fixed capacity. The number of live lease/publication
/// records is capped by `max_keys`; expired empty records are removed, while a
/// single actor-wide generation counter preserves fencing across key removal.
#[derive(Clone)]
pub struct InMemoryBackend {
    sender: mpsc::Sender<Command>,
}

impl InMemoryBackend {
    /// Starts the bounded actor inside the current Tokio runtime.
    pub fn new(max_keys: usize) -> Result<Self, InMemoryBackendInitError> {
        if max_keys == 0 {
            return Err(InMemoryBackendInitError::ZeroCapacity);
        }
        if max_keys > MAX_TRACKED_KEYS {
            return Err(InMemoryBackendInitError::CapacityTooLarge);
        }
        let runtime =
            Handle::try_current().map_err(|_| InMemoryBackendInitError::NoTokioRuntime)?;
        let (sender, receiver) = mpsc::channel(COMMAND_CAPACITY);
        runtime.spawn(run_actor(receiver, max_keys));
        Ok(Self { sender })
    }
}

struct HolderRecord {
    token: LeaseToken,
    generation: u64,
    expires_at: Instant,
}

struct PublicationRecord {
    token: LeaseToken,
    generation: u64,
    outcome: PublishedOutcome,
    expires_at: Instant,
}

#[derive(Default)]
struct KeyRecord {
    holder: Option<HolderRecord>,
    publication: Option<PublicationRecord>,
}

enum Command {
    Acquire {
        key: LeaseKey,
        token: LeaseToken,
        ttl: Duration,
        reply: oneshot::Sender<Result<AcquireOutcome, BackendError>>,
    },
    Renew {
        lease: Lease,
        ttl: Duration,
        reply: oneshot::Sender<Result<MutationOutcome, BackendError>>,
    },
    Publish {
        lease: Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
        reply: oneshot::Sender<Result<MutationOutcome, BackendError>>,
    },
    Complete {
        lease: Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
        reply: oneshot::Sender<Result<MutationOutcome, BackendError>>,
    },
    HolderAdvertisement {
        key: LeaseKey,
        reply: oneshot::Sender<Result<Option<HolderAdvertisement>, BackendError>>,
    },
    ReadPublished {
        key: LeaseKey,
        reply: oneshot::Sender<Result<Option<PublishedValue>, BackendError>>,
    },
    Release {
        lease: Lease,
        reply: oneshot::Sender<Result<MutationOutcome, BackendError>>,
    },
}

async fn run_actor(mut receiver: mpsc::Receiver<Command>, max_keys: usize) {
    let mut records = HashMap::<LeaseKey, KeyRecord>::new();
    let mut generation = 0_u64;

    while let Some(command) = receiver.recv().await {
        match command {
            Command::Acquire {
                key,
                token,
                ttl,
                reply,
            } => {
                prune_key(&mut records, &key, Instant::now());
                let result = acquire(&mut records, &mut generation, max_keys, key, token, ttl);
                let _ = reply.send(result);
            }
            Command::Renew { lease, ttl, reply } => {
                prune_key(&mut records, &lease.key, Instant::now());
                let result = renew(&mut records, &lease, ttl);
                let _ = reply.send(result);
            }
            Command::Publish {
                lease,
                outcome,
                ttl,
                reply,
            } => {
                prune_key(&mut records, &lease.key, Instant::now());
                let result = publish(&mut records, &lease, outcome, ttl);
                let _ = reply.send(result);
            }
            Command::Complete {
                lease,
                outcome,
                ttl,
                reply,
            } => {
                prune_key(&mut records, &lease.key, Instant::now());
                let result = complete(&mut records, &lease, outcome, ttl);
                let _ = reply.send(result);
            }
            Command::HolderAdvertisement { key, reply } => {
                prune_key(&mut records, &key, Instant::now());
                let result = holder_advertisement(&records, &key);
                let _ = reply.send(Ok(result));
            }
            Command::ReadPublished { key, reply } => {
                prune_key(&mut records, &key, Instant::now());
                let result = read_published(&records, &key);
                let _ = reply.send(Ok(result));
            }
            Command::Release { lease, reply } => {
                prune_key(&mut records, &lease.key, Instant::now());
                let result = release(&mut records, &lease);
                let _ = reply.send(result);
            }
        }
    }
}

fn prune_key(records: &mut HashMap<LeaseKey, KeyRecord>, key: &LeaseKey, now: Instant) {
    let should_remove = if let Some(record) = records.get_mut(key) {
        if record
            .holder
            .as_ref()
            .is_some_and(|holder| holder.expires_at <= now)
        {
            record.holder = None;
        }
        if record
            .publication
            .as_ref()
            .is_some_and(|publication| publication.expires_at <= now)
        {
            record.publication = None;
        }
        record.holder.is_none() && record.publication.is_none()
    } else {
        false
    };
    if should_remove {
        records.remove(key);
    }
}

fn prune_expired(records: &mut HashMap<LeaseKey, KeyRecord>, now: Instant) {
    records.retain(|_, record| {
        if record
            .holder
            .as_ref()
            .is_some_and(|holder| holder.expires_at <= now)
        {
            record.holder = None;
        }
        if record
            .publication
            .as_ref()
            .is_some_and(|publication| publication.expires_at <= now)
        {
            record.publication = None;
        }
        record.holder.is_some() || record.publication.is_some()
    });
}

fn acquire(
    records: &mut HashMap<LeaseKey, KeyRecord>,
    generation: &mut u64,
    max_keys: usize,
    key: LeaseKey,
    token: LeaseToken,
    ttl: Duration,
) -> Result<AcquireOutcome, BackendError> {
    validate_ttl(BackendOperation::Acquire, ttl)?;
    if let Some(record) = records.get(&key) {
        if let Some(holder) = &record.holder {
            return Ok(AcquireOutcome::Busy(HolderAdvertisement {
                token: holder.token,
                generation: holder.generation,
                expires_in: holder.expires_at.saturating_duration_since(Instant::now()),
            }));
        }
    } else if records.len() >= max_keys {
        prune_expired(records, Instant::now());
        if records.len() >= max_keys {
            return Err(BackendError::new(
                BackendOperation::Acquire,
                OperationCertainty::NotApplied,
                BackendErrorKind::Capacity,
            ));
        }
    }

    let next_generation = generation
        .checked_add(1)
        .filter(|next| *next <= i64::MAX as u64);
    let Some(next_generation) = next_generation else {
        return Err(BackendError::new(
            BackendOperation::Acquire,
            OperationCertainty::NotApplied,
            BackendErrorKind::GenerationExhausted,
        ));
    };
    *generation = next_generation;

    let expires_at = Instant::now() + ttl;
    let record = records.entry(key.clone()).or_default();
    record.holder = Some(HolderRecord {
        token,
        generation: next_generation,
        expires_at,
    });
    Ok(AcquireOutcome::Acquired(Lease {
        key,
        token,
        generation: next_generation,
    }))
}

fn renew(
    records: &mut HashMap<LeaseKey, KeyRecord>,
    lease: &Lease,
    ttl: Duration,
) -> Result<MutationOutcome, BackendError> {
    validate_ttl(BackendOperation::Renew, ttl)?;
    let Some(record) = records.get_mut(&lease.key) else {
        return Ok(MutationOutcome::NotOwner);
    };
    let Some(holder) = record.holder.as_mut() else {
        return Ok(MutationOutcome::NotOwner);
    };
    if !holder_matches(holder, lease) || holder.expires_at <= Instant::now() {
        return Ok(MutationOutcome::NotOwner);
    }
    holder.expires_at = Instant::now() + ttl;
    Ok(MutationOutcome::Applied)
}

fn publish(
    records: &mut HashMap<LeaseKey, KeyRecord>,
    lease: &Lease,
    outcome: PublishedOutcome,
    ttl: Duration,
) -> Result<MutationOutcome, BackendError> {
    validate_ttl(BackendOperation::Publish, ttl)?;
    validate_payload(BackendOperation::Publish, &outcome)?;
    let Some(record) = records.get_mut(&lease.key) else {
        return Ok(MutationOutcome::NotOwner);
    };
    let Some(holder) = record.holder.as_ref() else {
        return Ok(MutationOutcome::NotOwner);
    };
    if !holder_matches(holder, lease) || holder.expires_at <= Instant::now() {
        return Ok(MutationOutcome::NotOwner);
    }
    record.publication = Some(PublicationRecord {
        token: lease.token,
        generation: lease.generation,
        outcome,
        expires_at: Instant::now() + ttl,
    });
    Ok(MutationOutcome::Applied)
}

fn complete(
    records: &mut HashMap<LeaseKey, KeyRecord>,
    lease: &Lease,
    outcome: PublishedOutcome,
    ttl: Duration,
) -> Result<MutationOutcome, BackendError> {
    validate_ttl(BackendOperation::Complete, ttl)?;
    validate_payload(BackendOperation::Complete, &outcome)?;
    let Some(record) = records.get_mut(&lease.key) else {
        return Ok(MutationOutcome::NotOwner);
    };
    let Some(holder) = record.holder.as_ref() else {
        return Ok(MutationOutcome::NotOwner);
    };
    if !holder_matches(holder, lease) || holder.expires_at <= Instant::now() {
        return Ok(MutationOutcome::NotOwner);
    }
    record.publication = Some(PublicationRecord {
        token: lease.token,
        generation: lease.generation,
        outcome,
        expires_at: Instant::now() + ttl,
    });
    record.holder = None;
    Ok(MutationOutcome::Applied)
}

fn holder_advertisement(
    records: &HashMap<LeaseKey, KeyRecord>,
    key: &LeaseKey,
) -> Option<HolderAdvertisement> {
    let holder = records.get(key)?.holder.as_ref()?;
    Some(HolderAdvertisement {
        token: holder.token,
        generation: holder.generation,
        expires_in: holder.expires_at.saturating_duration_since(Instant::now()),
    })
}

fn read_published(
    records: &HashMap<LeaseKey, KeyRecord>,
    key: &LeaseKey,
) -> Option<PublishedValue> {
    let publication = records.get(key)?.publication.as_ref()?;
    Some(PublishedValue {
        token: publication.token,
        generation: publication.generation,
        outcome: publication.outcome.clone(),
        expires_in: publication
            .expires_at
            .saturating_duration_since(Instant::now()),
    })
}

fn release(
    records: &mut HashMap<LeaseKey, KeyRecord>,
    lease: &Lease,
) -> Result<MutationOutcome, BackendError> {
    let Some(record) = records.get_mut(&lease.key) else {
        return Ok(MutationOutcome::NotOwner);
    };
    let Some(holder) = record.holder.as_ref() else {
        return Ok(MutationOutcome::NotOwner);
    };
    if !holder_matches(holder, lease) || holder.expires_at <= Instant::now() {
        return Ok(MutationOutcome::NotOwner);
    }
    record.holder = None;
    Ok(MutationOutcome::Applied)
}

fn holder_matches(holder: &HolderRecord, lease: &Lease) -> bool {
    holder.token == lease.token && holder.generation == lease.generation
}

fn validate_ttl(operation: BackendOperation, ttl: Duration) -> Result<(), BackendError> {
    if !(MIN_TTL..=MAX_TTL).contains(&ttl) {
        return Err(BackendError::new(
            operation,
            OperationCertainty::NotApplied,
            BackendErrorKind::InvalidTtl,
        ));
    }
    Ok(())
}

fn validate_payload(
    operation: BackendOperation,
    outcome: &PublishedOutcome,
) -> Result<(), BackendError> {
    if outcome.payload().len() > MAX_VALUE_BYTES {
        return Err(BackendError::new(
            operation,
            OperationCertainty::NotApplied,
            BackendErrorKind::OversizedValue,
        ));
    }
    Ok(())
}

fn compact_outcome(
    operation: BackendOperation,
    outcome: PublishedOutcome,
) -> Result<PublishedOutcome, BackendError> {
    validate_payload(operation, &outcome)?;
    let payload = crate::PublishedOutcome::payload(&outcome);
    let compact = bytes::Bytes::copy_from_slice(payload);
    Ok(match outcome {
        PublishedOutcome::Success(_) => PublishedOutcome::Success(compact),
        PublishedOutcome::Failure(_) => PublishedOutcome::Failure(compact),
    })
}

fn failed_future<T: Send + 'static>(error: BackendError) -> BackendFuture<'static, T> {
    Box::pin(async move { Err(error) })
}

fn channel_closed(operation: BackendOperation, certainty: OperationCertainty) -> BackendError {
    BackendError::new(operation, certainty, BackendErrorKind::Unavailable)
}

async fn send_and_receive<T>(
    sender: &mpsc::Sender<Command>,
    command: Command,
    reply: oneshot::Receiver<Result<T, BackendError>>,
    operation: BackendOperation,
    certainty_after_send: OperationCertainty,
) -> Result<T, BackendError> {
    sender
        .send(command)
        .await
        .map_err(|_| channel_closed(operation, OperationCertainty::NotApplied))?;
    reply
        .await
        .map_err(|_| channel_closed(operation, certainty_after_send))?
}

impl LeaseBackend for InMemoryBackend {
    fn acquire<'a>(
        &'a self,
        key: &'a LeaseKey,
        token: LeaseToken,
        ttl: Duration,
    ) -> BackendFuture<'a, AcquireOutcome> {
        if let Err(error) = validate_ttl(BackendOperation::Acquire, ttl) {
            return failed_future(error);
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let command = Command::Acquire {
            key: key.clone(),
            token,
            ttl,
            reply: reply_tx,
        };
        Box::pin(send_and_receive(
            &self.sender,
            command,
            reply_rx,
            BackendOperation::Acquire,
            OperationCertainty::Unknown,
        ))
    }

    fn renew<'a>(&'a self, lease: &'a Lease, ttl: Duration) -> BackendFuture<'a, MutationOutcome> {
        if let Err(error) = validate_ttl(BackendOperation::Renew, ttl) {
            return failed_future(error);
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let command = Command::Renew {
            lease: lease.clone(),
            ttl,
            reply: reply_tx,
        };
        Box::pin(send_and_receive(
            &self.sender,
            command,
            reply_rx,
            BackendOperation::Renew,
            OperationCertainty::Unknown,
        ))
    }

    fn publish<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        if let Err(error) = validate_ttl(BackendOperation::Publish, ttl) {
            return failed_future(error);
        }
        let outcome = match compact_outcome(BackendOperation::Publish, outcome) {
            Ok(outcome) => outcome,
            Err(error) => return failed_future(error),
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        let command = Command::Publish {
            lease: lease.clone(),
            outcome,
            ttl,
            reply: reply_tx,
        };
        Box::pin(send_and_receive(
            &self.sender,
            command,
            reply_rx,
            BackendOperation::Publish,
            OperationCertainty::Unknown,
        ))
    }

    fn complete<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        if let Err(error) = validate_ttl(BackendOperation::Complete, ttl) {
            return failed_future(error);
        }
        let outcome = match compact_outcome(BackendOperation::Complete, outcome) {
            Ok(outcome) => outcome,
            Err(error) => return failed_future(error),
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        let command = Command::Complete {
            lease: lease.clone(),
            outcome,
            ttl,
            reply: reply_tx,
        };
        Box::pin(send_and_receive(
            &self.sender,
            command,
            reply_rx,
            BackendOperation::Complete,
            OperationCertainty::Unknown,
        ))
    }

    fn holder_advertisement<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<HolderAdvertisement>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let command = Command::HolderAdvertisement {
            key: key.clone(),
            reply: reply_tx,
        };
        Box::pin(send_and_receive(
            &self.sender,
            command,
            reply_rx,
            BackendOperation::ReadHolder,
            OperationCertainty::NotApplied,
        ))
    }

    fn read_published<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<PublishedValue>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let command = Command::ReadPublished {
            key: key.clone(),
            reply: reply_tx,
        };
        Box::pin(send_and_receive(
            &self.sender,
            command,
            reply_rx,
            BackendOperation::ReadPublished,
            OperationCertainty::NotApplied,
        ))
    }

    fn release<'a>(&'a self, lease: &'a Lease) -> BackendFuture<'a, MutationOutcome> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let command = Command::Release {
            lease: lease.clone(),
            reply: reply_tx,
        };
        Box::pin(send_and_receive(
            &self.sender,
            command,
            reply_rx,
            BackendOperation::Release,
            OperationCertainty::Unknown,
        ))
    }
}
