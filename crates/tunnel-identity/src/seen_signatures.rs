//! Certificate signatures that were already found valid.
//!
//! A device or a relay presents the same certificate at every connection, and
//! each time its handshake checks the authority's signature on it again. That
//! answer never changes: a signature is valid for one key and one message, or
//! it is not. So a valid one is remembered, and the next check compares a
//! digest instead of computing an ML-DSA verification.
//!
//! **Nothing else is remembered.** For every connection webpki still builds
//! the path to a configured authority and checks validity in time, usage and
//! constraints, and the peer still proves that it holds the private key: that
//! signature differs each time and is not looked up here. Whether a device is
//! known and not revoked is decided after the handshake, from the catalog. An
//! authority that is no longer configured is no longer on any path, so what
//! was remembered about its signatures is never asked for. All of it is
//! dropped as well whenever a verifier is built, as for a change of
//! authorities, and with the process.
//!
//! What is wrong is not remembered, so it can neither fill the table nor stay
//! wrong. Only the holder of an authority's key can add to the table.

use std::{
    fmt,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use rustls::{
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms},
    pki_types::{
        AlgorithmIdentifier, FipsStatus, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
    },
};
use sha2::{Digest, Sha256};

/// 65,536 signatures at most, in 2 MiB. Memory is taken 8 KiB at a time, when
/// the first signature falls there.
const PARTS: usize = 256;
const BUCKETS: usize = 64;
const WAYS: usize = 4;

type Slot = [AtomicU64; 4];
type Bucket = [Slot; WAYS];
type Part = OnceLock<Box<[Bucket]>>;

struct Table {
    /// Makes the digests of this process unlike those of any other.
    salt: [u8; 32],
    parts: [Part; PARTS],
}

impl Table {
    fn new(salt: [u8; 32]) -> Self {
        Self {
            salt,
            parts: [const { OnceLock::new() }; PARTS],
        }
    }

    /// All that the answer depends on, each with its length in front so that
    /// no two questions have the same bytes.
    fn digest(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> [u64; 4] {
        let mut hash = Sha256::new_with_prefix(self.salt);
        for part in [public_key, message, signature] {
            hash.update((part.len() as u64).to_le_bytes());
            hash.update(part);
        }
        let digest: [u8; 32] = hash.finalize().into();
        let mut words = [0; 4];
        for (word, bytes) in words.iter_mut().zip(digest.as_chunks::<8>().0) {
            *word = u64::from_le_bytes(*bytes);
        }
        words
    }

    fn part(&self, digest: &[u64; 4]) -> &Part {
        &self.parts[(digest[1] % PARTS as u64) as usize]
    }

    fn bucket<'a>(part: &'a [Bucket], digest: &[u64; 4]) -> &'a Bucket {
        &part[(digest[2] % BUCKETS as u64) as usize]
    }

    /// The four words of a slot are read one by one, so a read beside a write
    /// can see words of several digests. All 256 bits still have to be those
    /// of the digest that is asked for, each word at its own place, so a mix
    /// is as hard to hit as a whole digest.
    fn holds(&self, digest: &[u64; 4]) -> bool {
        self.part(digest).get().is_some_and(|part| {
            Self::bucket(part, digest).iter().any(|slot| {
                slot.iter()
                    .zip(digest)
                    .all(|(word, wanted)| word.load(Ordering::Relaxed) == *wanted)
            })
        })
    }

    fn keep(&self, digest: &[u64; 4]) {
        let part = self.part(digest).get_or_init(|| {
            let empty = || [const { [const { AtomicU64::new(0) }; 4] }; WAYS];
            std::iter::repeat_with(empty).take(BUCKETS).collect()
        });
        let bucket = Self::bucket(part, digest);
        let free = bucket
            .iter()
            .find(|slot| slot[0].load(Ordering::Relaxed) == 0);
        // Any may go: what is missing is only computed again.
        let slot = free.unwrap_or(&bucket[(digest[3] % WAYS as u64) as usize]);
        for (word, value) in slot.iter().zip(digest) {
            word.store(*value, Ordering::Relaxed);
        }
    }

    fn forget(&self) {
        for word in self
            .parts
            .iter()
            .filter_map(OnceLock::get)
            .flat_map(|part| part.iter().flatten().flatten())
        {
            word.store(0, Ordering::Relaxed);
        }
    }
}

/// An algorithm that asks the table first.
struct Remembering {
    inner: &'static dyn SignatureVerificationAlgorithm,
    table: Table,
}

impl fmt::Debug for Remembering {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Remembering")
            .field(&self.inner)
            .finish()
    }
}

impl SignatureVerificationAlgorithm for Remembering {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let digest = self.table.digest(public_key, message, signature);
        if self.table.holds(&digest) {
            return Ok(());
        }
        self.inner
            .verify_signature(public_key, message, signature)?;
        self.table.keep(&digest);
        Ok(())
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.inner.public_key_alg_id()
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.inner.signature_alg_id()
    }

    fn fips_status(&self) -> FipsStatus {
        self.inner.fips_status()
    }
}

/// The one table of this process, and the provider's algorithms with it.
struct Shared {
    all: Vec<&'static dyn SignatureVerificationAlgorithm>,
    memory: Option<&'static Remembering>,
}

/// The provider's algorithms, of which ML-DSA-65 remembers what it found on
/// certificates. `mapping`, by which a peer's proof of its key is checked, is
/// the provider's own. What was remembered before this call is forgotten.
pub(crate) fn remembering(provider: &CryptoProvider) -> WebPkiSupportedAlgorithms {
    static SHARED: OnceLock<Shared> = OnceLock::new();
    let own = provider.signature_verification_algorithms;
    let shared = SHARED.get_or_init(|| {
        let mut salt = [0; 32];
        let inner = own
            .all
            .iter()
            .find(|algorithm| algorithm.signature_alg_id() == alg_id::ML_DSA_65)
            // Without random bytes, all TLS in this process is about to fail.
            .filter(|_| provider.secure_random.fill(&mut salt).is_ok());
        let memory = inner.map(|inner| {
            let table = Table::new(salt);
            &*Box::leak(Box::new(Remembering {
                inner: *inner,
                table,
            }))
        });
        let all = own.all.iter().map(|algorithm| match memory {
            Some(memory) if algorithm.signature_alg_id() == alg_id::ML_DSA_65 => memory,
            _ => *algorithm,
        });
        Shared {
            all: all.collect(),
            memory,
        }
    });
    if let Some(memory) = shared.memory {
        memory.table.forget();
    }
    WebPkiSupportedAlgorithms {
        all: &shared.all,
        mapping: own.mapping,
    }
}

#[cfg(test)]
mod tests;
