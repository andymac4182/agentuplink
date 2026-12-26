//! X25519MLKEM768 for rustls's ring provider, which has only X25519, because
//! aws-lc-rs does not build for a browser.  The group is
//! draft-ietf-tls-ecdhe-mlkem's: ML-KEM's part goes first in both shares and
//! in the secret.

use ml_kem::{
    Ciphertext, MlKem768,
    kem::{Decapsulate, Kem, KeyExport},
    ml_kem_768::DecapsulationKey,
};
use rustls::{
    Error, NamedGroup, PeerMisbehaved,
    crypto::{
        ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup, ring::kx_group::X25519,
    },
};

const CIPHERTEXT: usize = 1088;

#[expect(
    deprecated,
    reason = "it only says that post-quantum is missing, which is added here"
)]
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![&Hybrid],
        ..rustls::crypto::ring::default_provider()
    }
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    use rustls::crypto::hash::Hash;
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
    let hash: &dyn Hash = suite.tls13().expect("a TLS 1.3 suite").common.hash_provider;
    let mut out = [0; 32];
    out.copy_from_slice(hash.hash(bytes).as_ref());
    out
}

#[derive(Debug)]
struct Hybrid;

impl SupportedKxGroup for Hybrid {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = X25519.start()?;
        let (secret, public) = MlKem768::generate_keypair();
        let mut share = public.to_bytes().to_vec();
        share.extend_from_slice(classical.pub_key());
        Ok(Box::new(Started {
            classical,
            secret,
            share,
        }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

struct Started {
    classical: Box<dyn ActiveKeyExchange>,
    secret: DecapsulationKey,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Started {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let invalid = || Error::from(PeerMisbehaved::InvalidKeyShare);
        let (ciphertext, classical) = peer.split_at_checked(CIPHERTEXT).ok_or_else(invalid)?;
        let ciphertext = Ciphertext::<MlKem768>::try_from(ciphertext).map_err(|_| invalid())?;
        let mut secret = self.secret.decapsulate(&ciphertext).to_vec();
        secret.extend_from_slice(self.classical.complete(classical)?.secret_bytes());
        Ok(SharedSecret::from(secret))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}
