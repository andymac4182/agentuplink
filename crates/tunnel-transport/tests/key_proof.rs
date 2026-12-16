//! Key proof in protocol: the verifier that stands in for the mTLS handshake
//! when TLS is terminated before the relay.
//!
//! Every certificate and key here is generated at test time.

use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tunnel_transport::{
    CertificateRole, KeyProofError, KeyProofSigner, KeyProofVerifier, MAX_KEY_PROOF_CHAIN,
    sign_key_proof, verify_device_certificate_chain_pem,
};

const DEVICE_ID: &str = "0f6c3a5e-7b1d-4c2a-9e8f-1a2b3c4d5e6f";

struct Authority {
    certificate: rcgen::Certificate,
    key: KeyPair,
}

impl Authority {
    fn new(name: &str) -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("authority key");
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let certificate = params.self_signed(&key).expect("authority certificate");
        Self { certificate, key }
    }

    fn pem(&self) -> String {
        self.certificate.pem()
    }

    fn issue(&self, role_uri: &str) -> Leaf {
        self.issue_for(role_uri, ExtendedKeyUsagePurpose::ClientAuth)
    }

    fn issue_for(&self, role_uri: &str, usage: ExtendedKeyUsagePurpose) -> Leaf {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("leaf key");
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, "leaf");
        params.subject_alt_names.push(SanType::URI(
            role_uri.to_owned().try_into().expect("role URI"),
        ));
        params.extended_key_usages = vec![usage];
        let issuer = rcgen::Issuer::from_ca_cert_der(self.certificate.der(), &self.key)
            .expect("authority issuer");
        let certificate = params.signed_by(&key, &issuer).expect("leaf certificate");
        Leaf {
            der: certificate.der().clone(),
            pem: certificate.pem(),
            key,
        }
    }
}

struct Leaf {
    der: CertificateDer<'static>,
    pem: String,
    key: KeyPair,
}

impl Leaf {
    fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.serialize_der()))
    }

    fn sign(&self, transcript: &[u8]) -> (u16, Vec<u8>) {
        sign_key_proof(self.private_key(), transcript).expect("sign")
    }
}

fn device_uri() -> String {
    format!("urn:agent-tunnel:device:{DEVICE_ID}")
}

#[test]
fn registration_checks_the_chain_usage_role_and_limit_before_admission() {
    let ca = Authority::new("device authority");
    let trust = ca.pem();
    let check =
        |chain: &str| verify_device_certificate_chain_pem(chain.as_bytes(), trust.as_bytes());
    let device = ca.issue(&device_uri());
    assert_eq!(
        check(&device.pem).expect("trusted device"),
        tunnel_transport::leaf_identity_from_der(&device.der).expect("leaf")
    );
    let other = Authority::new("other authority").issue(&device_uri());
    let server = ca.issue_for(&device_uri(), ExtendedKeyUsagePurpose::ServerAuth);
    for wrong in [other, server] {
        assert!(matches!(check(&wrong.pem), Err(KeyProofError::Chain(_))));
    }
    let peer = ca.issue("urn:agent-tunnel:peer:relay-01");
    assert!(matches!(check(&peer.pem), Err(KeyProofError::NotDevice)));
    assert!(matches!(check(""), Err(KeyProofError::EmptyChain)));
    assert!(matches!(
        check(&device.pem.repeat(MAX_KEY_PROOF_CHAIN + 1)),
        Err(KeyProofError::ChainTooLong)
    ));
    let malformed = "-----BEGIN CERTIFICATE-----\nprivate-canary!\n-----END CERTIFICATE-----\n";
    let error = check(malformed).expect_err("malformed chain");
    assert!(!error.to_string().contains("private-canary"));
}

#[test]
fn a_valid_proof_yields_the_identity_the_listener_would() {
    let authority = Authority::new("device authority");
    let verifier = KeyProofVerifier::from_client_ca_pem(authority.pem().as_bytes()).expect("ca");
    let device = authority.issue(&device_uri());
    let transcript = b"transcript-under-test";
    let (scheme, signature) = device.sign(transcript);

    let identity = verifier
        .verify_device(
            std::slice::from_ref(&device.der),
            scheme,
            &signature,
            transcript,
            SystemTime::now(),
        )
        .expect("valid proof");

    assert_eq!(
        identity.role(),
        &CertificateRole::Device {
            id: DEVICE_ID.to_owned()
        }
    );
    // The same metadata the mTLS listener derives from the same leaf.
    let from_der = tunnel_transport::leaf_identity_from_der(device.der.as_ref()).expect("leaf");
    assert_eq!(identity, from_der);
}

/// A signer is loaded from a borrowed key once and signs any number of
/// transcripts: what a connector does for its control socket and every data
/// socket.  Its debug output shows nothing of the key.
#[test]
fn a_signer_loaded_once_signs_every_proof() {
    let authority = Authority::new("device authority");
    let verifier = KeyProofVerifier::from_client_ca_pem(authority.pem().as_bytes()).expect("ca");
    let device = authority.issue(&device_uri());
    let key = device.private_key();
    let signer = KeyProofSigner::new(&key).expect("load the key");
    // The signer does not borrow the DER: the caller may wipe or drop it.
    drop(key);
    for transcript in [b"control socket".as_slice(), b"data socket", b"rotation"] {
        let (scheme, signature) = signer.sign(transcript).expect("sign");
        verifier
            .verify_device(
                std::slice::from_ref(&device.der),
                scheme,
                &signature,
                transcript,
                SystemTime::now(),
            )
            .expect("each proof verifies");
    }
    assert_eq!(format!("{signer:?}"), "KeyProofSigner(<redacted>)");
}

#[test]
fn a_signature_over_other_bytes_is_refused() {
    let authority = Authority::new("device authority");
    let verifier = KeyProofVerifier::from_client_ca_pem(authority.pem().as_bytes()).expect("ca");
    let device = authority.issue(&device_uri());
    let (scheme, signature) = device.sign(b"transcript-a");

    let error = verifier
        .verify_device(
            std::slice::from_ref(&device.der),
            scheme,
            &signature,
            b"transcript-b",
            SystemTime::now(),
        )
        .expect_err("altered transcript");
    assert!(matches!(error, KeyProofError::Signature), "{error:?}");
}

#[test]
fn a_signature_by_another_key_is_refused() {
    let authority = Authority::new("device authority");
    let verifier = KeyProofVerifier::from_client_ca_pem(authority.pem().as_bytes()).expect("ca");
    let device = authority.issue(&device_uri());
    let other = authority.issue(&device_uri());
    let transcript = b"transcript-under-test";
    let (scheme, signature) = other.sign(transcript);

    let error = verifier
        .verify_device(
            std::slice::from_ref(&device.der),
            scheme,
            &signature,
            transcript,
            SystemTime::now(),
        )
        .expect_err("wrong key");
    assert!(matches!(error, KeyProofError::Signature), "{error:?}");
}

#[test]
fn a_chain_from_another_authority_is_refused() {
    let trusted = Authority::new("device authority");
    let other = Authority::new("another authority");
    let verifier = KeyProofVerifier::from_client_ca_pem(trusted.pem().as_bytes()).expect("ca");
    let device = other.issue(&device_uri());
    let transcript = b"transcript-under-test";
    let (scheme, signature) = device.sign(transcript);

    let error = verifier
        .verify_device(
            std::slice::from_ref(&device.der),
            scheme,
            &signature,
            transcript,
            SystemTime::now(),
        )
        .expect_err("untrusted issuer");
    assert!(matches!(error, KeyProofError::Chain(_)), "{error:?}");
}

#[test]
fn a_certificate_outside_its_validity_is_refused() {
    let authority = Authority::new("device authority");
    let verifier = KeyProofVerifier::from_client_ca_pem(authority.pem().as_bytes()).expect("ca");
    let device = authority.issue(&device_uri());
    let transcript = b"transcript-under-test";
    let (scheme, signature) = device.sign(transcript);
    // rcgen's default validity ends in 4096; judge the chain after that.
    let after_expiry = SystemTime::UNIX_EPOCH + Duration::from_secs(70_000_000_000);

    let error = verifier
        .verify_device(
            std::slice::from_ref(&device.der),
            scheme,
            &signature,
            transcript,
            after_expiry,
        )
        .expect_err("expired");
    assert!(matches!(error, KeyProofError::NotCurrent), "{error:?}");

    // rcgen's default validity starts in 1975; judge the chain before that.
    let before_validity = SystemTime::UNIX_EPOCH + Duration::from_secs(86_400);
    let error = verifier
        .verify_device(
            std::slice::from_ref(&device.der),
            scheme,
            &signature,
            transcript,
            before_validity,
        )
        .expect_err("not yet valid");
    assert!(matches!(error, KeyProofError::NotCurrent), "{error:?}");

    // The validity failure is reported whether or not the signature is the
    // device's, as the TLS alert is: the chain is judged first.
    let error = verifier
        .verify_device(
            std::slice::from_ref(&device.der),
            scheme,
            &signature,
            b"another transcript",
            after_expiry,
        )
        .expect_err("expired, bad signature");
    assert!(matches!(error, KeyProofError::NotCurrent), "{error:?}");
}

#[test]
fn a_peer_role_certificate_is_refused() {
    let authority = Authority::new("device authority");
    let verifier = KeyProofVerifier::from_client_ca_pem(authority.pem().as_bytes()).expect("ca");
    let peer = authority.issue("urn:agent-tunnel:peer:relay-01");
    let transcript = b"transcript-under-test";
    let (scheme, signature) = peer.sign(transcript);

    let error = verifier
        .verify_device(
            std::slice::from_ref(&peer.der),
            scheme,
            &signature,
            transcript,
            SystemTime::now(),
        )
        .expect_err("peer role");
    assert!(matches!(error, KeyProofError::NotDevice), "{error:?}");
}

#[test]
fn an_empty_or_overlong_chain_is_refused_before_any_verification() {
    let authority = Authority::new("device authority");
    let verifier = KeyProofVerifier::from_client_ca_pem(authority.pem().as_bytes()).expect("ca");
    let device = authority.issue(&device_uri());
    let transcript = b"transcript-under-test";
    let (scheme, signature) = device.sign(transcript);

    let error = verifier
        .verify_device(&[], scheme, &signature, transcript, SystemTime::now())
        .expect_err("empty chain");
    assert!(matches!(error, KeyProofError::EmptyChain), "{error:?}");

    let overlong = vec![device.der.clone(); MAX_KEY_PROOF_CHAIN + 1];
    let error = verifier
        .verify_device(&overlong, scheme, &signature, transcript, SystemTime::now())
        .expect_err("overlong chain");
    assert!(matches!(error, KeyProofError::ChainTooLong), "{error:?}");
}

#[test]
fn a_scheme_outside_the_proof_set_is_refused() {
    let authority = Authority::new("device authority");
    let verifier = KeyProofVerifier::from_client_ca_pem(authority.pem().as_bytes()).expect("ca");
    let device = authority.issue(&device_uri());
    let transcript = b"transcript-under-test";
    let (_, signature) = device.sign(transcript);
    // ECDSA_SHA1_Legacy: a real code point that a proof may never use.
    let error = verifier
        .verify_device(
            std::slice::from_ref(&device.der),
            0x0203,
            &signature,
            transcript,
            SystemTime::now(),
        )
        .expect_err("legacy scheme");
    assert!(
        matches!(error, KeyProofError::UnsupportedScheme),
        "{error:?}"
    );
}
