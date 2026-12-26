use std::{
    sync::atomic::AtomicUsize,
    time::{Duration, SystemTime},
};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ML_DSA_65, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use super::*;
use crate::{KeyProofError, KeyProofSigner, KeyProofVerifier};

/// Says yes when the signature is the message backwards after the key, and
/// counts how often it is asked.
#[derive(Debug, Default)]
struct Counting(AtomicUsize);

impl SignatureVerificationAlgorithm for Counting {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        self.0.fetch_add(1, Ordering::Relaxed);
        let valid = [public_key, message].concat();
        let valid = signature.iter().eq(valid.iter().rev());
        valid.then_some(()).ok_or(InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_65
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_65
    }
}

fn counted() -> (&'static Counting, Remembering) {
    let inner: &'static Counting = Box::leak(Box::default());
    let table = Table::new([7; 32]);
    (inner, Remembering { inner, table })
}

fn sign(public_key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut signature = [public_key, message].concat();
    signature.reverse();
    signature
}

#[test]
fn a_valid_signature_is_computed_once_and_a_wrong_one_every_time() {
    let (inner, algorithm) = counted();
    let (key, message) = (b"key".as_slice(), b"message".as_slice());
    let good = sign(key, message);
    let asked = |key: &[u8], message: &[u8], signature: &[u8]| {
        let before = inner.0.load(Ordering::Relaxed);
        let answer = algorithm.verify_signature(key, message, signature).is_ok();
        (answer, inner.0.load(Ordering::Relaxed) - before)
    };
    assert_eq!(asked(key, message, &good), (true, 1));
    for _ in 0..3 {
        assert_eq!(asked(key, message, &good), (true, 0));
        // One bit off anywhere, or the same bytes cut in another place.
        assert_eq!(asked(b"kex", message, &good), (false, 1));
        assert_eq!(asked(key, b"messagf", &good), (false, 1));
        assert_eq!(asked(key, message, &good[1..]), (false, 1));
        assert_eq!(asked(b"keym", b"essagee", &good), (false, 1));
    }
    // Another cut of the same bytes that is valid as well is still another
    // question.
    assert_eq!(asked(b"keym", b"essage", &good), (true, 1));
    algorithm.table.forget();
    assert_eq!(asked(key, message, &good), (true, 1));
    assert_eq!(asked(key, message, &good), (true, 0));
}

#[test]
fn more_signatures_than_there_is_room_for_are_computed_again() {
    let (inner, algorithm) = counted();
    let all = PARTS * BUCKETS * WAYS;
    let sum = |from: usize, to: usize| {
        for number in from..to {
            let message = number.to_le_bytes();
            let signature = sign(b"key", &message);
            algorithm
                .verify_signature(b"key", &message, &signature)
                .unwrap();
        }
        inner.0.swap(0, Ordering::Relaxed)
    };
    let fleet = 20_000;
    assert_eq!(sum(0, fleet), fleet);
    let again = sum(0, fleet);
    assert!(again < fleet / 50, "{again} of {fleet} were lost");
    sum(fleet, all * 2);
    assert!(sum(0, fleet) > fleet / 2, "the table cannot hold all");
}

#[test]
fn threads_that_write_and_read_at_once_never_see_a_wrong_yes() {
    let (_, algorithm) = counted();
    std::thread::scope(|scope| {
        for thread in 0..4_usize {
            let algorithm = &algorithm;
            scope.spawn(move || {
                for number in 0..20_000_usize {
                    let message = (number * 4 + thread).to_le_bytes();
                    let good = sign(b"key", &message);
                    assert!(algorithm.verify_signature(b"key", &message, &good).is_ok());
                    assert!(algorithm.verify_signature(b"kex", &message, &good).is_err());
                    if number % 5_000 == 0 {
                        algorithm.table.forget();
                    }
                }
            });
        }
    });
}

struct Authority {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
}

fn authority() -> Authority {
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, "CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let pem = params.self_signed(&key).unwrap().pem();
    let issuer = Issuer::new(params, key);
    Authority { pem, issuer }
}

/// The real algorithm: a certificate that was accepted a moment ago is still
/// refused for each of the reasons that can come up later.
#[test]
fn a_remembered_certificate_is_refused_for_every_other_reason() {
    let now = SystemTime::now();
    let day = Duration::from_hours(24);
    let (first, second) = (authority(), authority());
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    let role = "urn:agent-tunnel:device:remembered".try_into().unwrap();
    params.subject_alt_names.push(SanType::URI(role));
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.not_before = (now - day).into();
    params.not_after = (now + day).into();
    let leaf = params.signed_by(&key, &first.issuer).unwrap();
    let chain = [CertificateDer::from(leaf.der().to_vec())];
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let signer = KeyProofSigner::new_ml_dsa_65(&key).unwrap();
    let (scheme, proof) = signer.sign(b"nonce").unwrap();

    let verifier = KeyProofVerifier::from_ml_dsa_65_client_ca_pem(first.pem.as_bytes()).unwrap();
    let verify = |chain: &[CertificateDer<'_>], proof: &[u8], nonce: &[u8], at| {
        verifier.verify_device(chain, scheme, proof, nonce, at)
    };
    for _ in 0..3 {
        verify(&chain, &proof, b"nonce", now).unwrap();
        assert!(matches!(
            verify(&chain, &proof, b"nonce", now + day * 2),
            Err(KeyProofError::NotCurrent)
        ));
        assert!(matches!(
            verify(&chain, &proof, b"nonce", now - day * 2),
            Err(KeyProofError::NotCurrent)
        ));
        // The proof of the key is for one nonce only.
        assert!(matches!(
            verify(&chain, &proof, b"other", now),
            Err(KeyProofError::Signature)
        ));
        // The last byte of the certificate is in the authority's signature.
        let mut bent = chain[0].to_vec();
        *bent.last_mut().unwrap() ^= 1;
        let bent = [CertificateDer::from(bent)];
        assert!(matches!(
            verify(&bent, &proof, b"nonce", now),
            Err(KeyProofError::Chain(_))
        ));
    }
    // An authority of the same name that did not sign it.
    let other = KeyProofVerifier::from_ml_dsa_65_client_ca_pem(second.pem.as_bytes()).unwrap();
    verify(&chain, &proof, b"nonce", now).unwrap();
    assert!(matches!(
        other.verify_device(&chain, scheme, &proof, b"nonce", now),
        Err(KeyProofError::Chain(_))
    ));
}

/// Only the list for certificates remembers. The one for a peer's proof of its
/// key is the provider's.
#[test]
fn a_proof_of_a_key_is_never_looked_up() {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let own = provider.signature_verification_algorithms;
    let new = remembering(&provider);
    assert!(std::ptr::eq(own.mapping, new.mapping));
    let ids = |all: &[&dyn SignatureVerificationAlgorithm]| {
        all.iter()
            .map(|it| (it.public_key_alg_id(), it.signature_alg_id()))
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(own.all), ids(new.all));
    let named: Vec<_> = new.all.iter().map(|it| format!("{it:?}")).collect();
    let count = named.iter().filter(|it| it.starts_with("Remembering"));
    assert_eq!(count.count(), 1);
    for (_, algorithms) in new.mapping {
        assert!(
            algorithms
                .iter()
                .all(|it| !format!("{it:?}").starts_with("Remembering"))
        );
    }
}
