//! The leader publishes a small immutable reference through one managed
//! Redis owner. The follower verifies it through the other owner's connection.

use bytes::Bytes;
use mesh_cache::admission::TierBudget;
use mesh_coordination::redis::RedisBackend;
use meshmallow_cache_distributed::{
    reference::{ReferenceConfig, ReferenceCoordinator, ReferenceMutationError, ReferenceStore},
    stream::{Verified, Verifier},
};
use redis_transport::Owner;
use sha2::{Digest, Sha256};
use std::{
    io,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Instant,
};

const LARGE_OBJECT_BYTES: usize = 128 * 1024;

#[derive(Clone)]
struct ImmutableReference {
    key: Bytes,
    version: Bytes,
}

struct MemoryStage {
    bytes: Vec<u8>,
    position: usize,
}

impl MemoryStage {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
            position: 0,
        }
    }
}

impl AsyncRead for MemoryStage {
    fn poll_read(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stage = self.get_mut();
        let start = stage.position;
        let end = start
            .saturating_add(buffer.remaining())
            .min(stage.bytes.len());
        buffer.put_slice(&stage.bytes[start..end]);
        stage.position = end;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MemoryStage {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stage = self.get_mut();
        if stage.bytes.try_reserve(bytes.len()).is_err() {
            return Poll::Ready(Err(io::Error::other("memory stage could not grow")));
        }
        stage.bytes.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct CommittedObject {
    reference: ImmutableReference,
    value: Bytes,
    expires_at: Instant,
}

#[derive(Default)]
struct MemoryReferenceStore {
    committed: OnceLock<CommittedObject>,
}

impl ReferenceStore for MemoryReferenceStore {
    type Reference = ImmutableReference;
    type Stage = MemoryStage;
    type Reader = std::io::Cursor<Vec<u8>>;
    type Error = io::Error;

    fn reference_for(&self, key: &[u8], version: &[u8]) -> Result<Self::Reference, Self::Error> {
        if key.is_empty() || version.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "reference identity is empty",
            ));
        }
        Ok(ImmutableReference {
            key: Bytes::copy_from_slice(key),
            version: Bytes::copy_from_slice(version),
        })
    }

    fn encode_reference(&self, reference: &Self::Reference) -> Result<Bytes, Self::Error> {
        let key_len = u32::try_from(reference.key.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "reference key is too large")
        })?;
        let version_len = u32::try_from(reference.version.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "reference version is too large",
            )
        })?;
        let mut encoded = Vec::with_capacity(8 + reference.key.len() + reference.version.len());
        encoded.extend_from_slice(&key_len.to_be_bytes());
        encoded.extend_from_slice(&reference.key);
        encoded.extend_from_slice(&version_len.to_be_bytes());
        encoded.extend_from_slice(&reference.version);
        Ok(Bytes::from(encoded))
    }

    fn decode_reference(&self, encoded: &[u8]) -> Result<Self::Reference, Self::Error> {
        if encoded.len() < 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reference is truncated",
            ));
        }
        let key_len = u32::from_be_bytes(encoded[..4].try_into().unwrap()) as usize;
        let key_end = 4usize
            .checked_add(key_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "reference key overflows"))?;
        if key_end + 4 > encoded.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reference key is truncated",
            ));
        }
        let version_len =
            u32::from_be_bytes(encoded[key_end..key_end + 4].try_into().unwrap()) as usize;
        let version_start = key_end + 4;
        if version_start.checked_add(version_len) != Some(encoded.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reference version is truncated",
            ));
        }
        Ok(ImmutableReference {
            key: Bytes::copy_from_slice(&encoded[4..key_end]),
            version: Bytes::copy_from_slice(&encoded[version_start..]),
        })
    }

    fn validate_reference(
        &self,
        reference: &Self::Reference,
        key: &[u8],
        version: &[u8],
    ) -> Result<bool, Self::Error> {
        Ok(reference.key.as_ref() == key && reference.version.as_ref() == version)
    }

    async fn create_stage(
        &self,
        _key: &[u8],
        _version: &[u8],
        expected_len: u64,
        deadline: Instant,
    ) -> Result<Self::Stage, Self::Error> {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "stage deadline elapsed",
            ));
        }
        let capacity = usize::try_from(expected_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "stage is too large"))?;
        Ok(MemoryStage::with_capacity(capacity))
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
        let object = self
            .committed
            .get()
            .filter(|object| {
                object.reference.key == reference.key
                    && object.reference.version == reference.version
            })
            .filter(|object| object.expires_at > Instant::now())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "immutable reference is absent")
            })?;
        Ok(std::io::Cursor::new(object.value.to_vec()))
    }

    async fn commit_verified(
        &self,
        reference: &Self::Reference,
        stage: &mut Verified<meshmallow_cache_distributed::reference::AdmittedStage<Self::Stage>>,
        expires_at: Instant,
        deadline: Instant,
    ) -> Result<(), ReferenceMutationError<Self::Error>> {
        if Instant::now() >= deadline {
            return Err(ReferenceMutationError::new(
                meshmallow_cache_distributed::engine::FailureCertainty::NotApplied,
                io::Error::new(io::ErrorKind::TimedOut, "reference commit deadline elapsed"),
            ));
        }
        let value = Bytes::copy_from_slice(&stage.as_inner().as_inner().bytes);
        let candidate = CommittedObject {
            reference: reference.clone(),
            value,
            expires_at,
        };
        if let Err(candidate) = self.committed.set(candidate) {
            if let Some(current) = self.committed.get()
                && current.reference.key == candidate.reference.key
                && current.reference.version == candidate.reference.version
                && current.value == candidate.value
            {
                return Ok(());
            }
            return Err(ReferenceMutationError::new(
                meshmallow_cache_distributed::engine::FailureCertainty::NotApplied,
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "reference version already differs",
                ),
            ));
        }
        Ok(())
    }
}

struct DigestVerifier {
    digest: Sha256,
    expected: [u8; 32],
}

impl DigestVerifier {
    fn new(value: &[u8]) -> Self {
        Self {
            digest: Sha256::new(),
            expected: Sha256::digest(value).into(),
        }
    }
}

impl Verifier for DigestVerifier {
    fn update(&mut self, chunk: &[u8]) {
        self.digest.update(chunk);
    }

    fn finish(self) -> bool {
        self.digest.finalize()[..] == self.expected
    }
}

pub(super) struct LargeReferenceOutcome {
    pub(super) verified: bool,
    pub(super) source_reads: usize,
    pub(super) stage_budget_available: bool,
}

pub(super) async fn run_large_reference(
    owners: &[Owner; 2],
) -> Result<LargeReferenceOutcome, String> {
    let bytes: Vec<u8> = (0..LARGE_OBJECT_BYTES)
        .map(|index| ((index.wrapping_mul(31).wrapping_add(7)) % 251) as u8)
        .collect();
    let mut source_reads = 0;
    let budget = Arc::new(TierBudget::new(2 * LARGE_OBJECT_BYTES, 4));
    let coordinator = |owner: &Owner| {
        let backend = Arc::new(
            RedisBackend::with_managed_owner(owner.clone()).with_timeout(Duration::from_secs(4)),
        );
        ReferenceCoordinator::new(
            backend,
            "cache-stack-large-reference-v1",
            Arc::clone(&budget),
            ReferenceConfig {
                max_object_bytes: 1024 * 1024,
                ..ReferenceConfig::default()
            },
        )
        .map_err(|error| error.to_string())
    };
    let store = MemoryReferenceStore::default();
    let source = bytes.clone();
    let first = coordinator(&owners[0])?
        .get_or_fill(
            &store,
            b"large-object",
            b"v1",
            bytes.len() as u64,
            mesh_coordination::MAX_TTL,
            Instant::now() + Duration::from_secs(10),
            || DigestVerifier::new(&bytes),
            || {
                source_reads += 1;
                async move { Ok::<_, io::Error>(Some(std::io::Cursor::new(source))) }
            },
        )
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "large reference fill returned a miss".to_owned())?;
    let first_ok = first.bytes_written() == bytes.len() as u64
        && first.stage().as_inner().bytes.as_slice() == bytes.as_slice();
    drop(first);
    let second = coordinator(&owners[1])?
        .get_or_fill(
            &store,
            b"large-object",
            b"v1",
            bytes.len() as u64,
            mesh_coordination::MAX_TTL,
            Instant::now() + Duration::from_secs(10),
            || DigestVerifier::new(&bytes),
            || {
                source_reads += 1;
                async { Ok::<_, io::Error>(None) }
            },
        )
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "large reference follower returned a miss".to_owned())?;
    let second_ok = second.bytes_written() == bytes.len() as u64
        && second.stage().as_inner().bytes.as_slice() == bytes.as_slice();
    drop(second);
    Ok(LargeReferenceOutcome {
        verified: first_ok && second_ok,
        source_reads,
        stage_budget_available: budget.available_bytes() == budget.byte_limit(),
    })
}
