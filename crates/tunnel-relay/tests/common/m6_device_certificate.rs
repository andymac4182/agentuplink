//! Shared ML-DSA device certificate fixture for the M6 process gates.
//!
//! `rcgen::CertificateSigningRequestParams::from_pem` asks x509-parser to
//! verify the CSR.  x509-parser's generic verifier does not currently include
//! ML-DSA, while the shipped credentials path emits ML-DSA-65 requests.  Keep
//! the proof-of-possession check explicit here, using the same AWS-LC
//! verification path as the relay's demo issuer, and only then copy the
//! parsed public key into rcgen's certificate builder.

use std::{fs, path::Path};

use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, PublicKeyData, SanType,
};
use uuid::Uuid;
use x509_parser::{
    certification_request::X509CertificationRequest,
    oid_registry::OID_X509_COMMON_NAME,
    pem::parse_x509_pem,
    prelude::{FromDer, X509Version},
};

const OID_ML_DSA_65: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 18];
const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1_952;

struct CsrPublicKey {
    point: Vec<u8>,
}

impl PublicKeyData for CsrPublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ML_DSA_65
    }
}

/// Create a synthetic ML-DSA-65 CA used only by the process fixtures.
pub(super) fn write_mldsa_device_ca(certificate: &Path, private_key: &Path, common_name: &str) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("device CA key");
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(2);
    let cert = params.self_signed(&key).expect("device CA certificate");
    fs::write(certificate, cert.pem()).expect("write device CA");
    fs::write(private_key, key.serialize_pem()).expect("write device CA key");
}

/// Sign one ML-DSA-65 device CSR with the synthetic fixture CA.
pub(super) fn issue_mldsa_device_certificate(
    csr: &Path,
    ca: &Path,
    ca_key: &Path,
    output: &Path,
    device: Uuid,
    not_before: Option<i64>,
    not_after: Option<i64>,
) {
    let csr_pem = fs::read_to_string(csr).expect("read device CSR");
    let public_key = parse_and_verify_csr(&csr_pem, device);

    let ca_pem = fs::read_to_string(ca).expect("read device CA");
    let ca_key_pem = fs::read_to_string(ca_key).expect("read device CA key");
    let ca_key = KeyPair::from_pem(&ca_key_pem).expect("parse device CA key");
    let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_pem, &ca_key).expect("parse device CA");

    let now = time::OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, format!("device/{device}"));
    params.subject_alt_names = vec![SanType::URI(
        format!("urn:agent-tunnel:device:{device}")
            .try_into()
            .expect("device role SAN"),
    )];
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.not_before = not_before
        .map(|value| time::OffsetDateTime::from_unix_timestamp(value).expect("notBefore"))
        .unwrap_or(now - time::Duration::minutes(1));
    params.not_after = not_after
        .map(|value| time::OffsetDateTime::from_unix_timestamp(value).expect("notAfter"))
        .unwrap_or(now + time::Duration::days(1));
    let certificate = params
        .signed_by(&public_key, &issuer)
        .expect("issue device certificate");
    fs::write(output, certificate.pem()).expect("write device certificate");
}

fn parse_and_verify_csr(pem: &str, device: Uuid) -> CsrPublicKey {
    let (remainder, pem) = parse_x509_pem(pem.as_bytes()).expect("parse device CSR PEM");
    assert!(
        remainder.iter().all(u8::is_ascii_whitespace),
        "device CSR PEM has trailing data"
    );
    assert_eq!(pem.label, "CERTIFICATE REQUEST", "device CSR PEM label");
    let (remainder, csr) =
        X509CertificationRequest::from_der(&pem.contents).expect("parse device CSR DER");
    assert!(remainder.is_empty(), "device CSR DER has trailing data");

    let info = &csr.certification_request_info;
    assert_eq!(info.version, X509Version::V1, "device CSR version");
    assert!(info.attributes().is_empty(), "device CSR attributes");
    let spki = &info.subject_pki;
    assert!(oid_is(&spki.algorithm.algorithm, OID_ML_DSA_65));
    assert!(spki.algorithm.parameters.is_none(), "ML-DSA parameters");
    assert_eq!(spki.subject_public_key.unused_bits, 0);
    assert_eq!(spki.subject_public_key.data.len(), ML_DSA_65_PUBLIC_KEY_LEN);
    assert!(oid_is(&csr.signature_algorithm.algorithm, OID_ML_DSA_65));
    assert!(csr.signature_algorithm.parameters.is_none());
    assert_eq!(csr.signature_value.unused_bits, 0);
    UnparsedPublicKey::new(&ML_DSA_65, spki.subject_public_key.data.as_ref())
        .verify(info.raw, csr.signature_value.data.as_ref())
        .expect("verify ML-DSA device CSR proof of possession");

    let expected = format!("device/{device}");
    let mut common_name = None;
    for attribute in info.subject.iter_attributes() {
        assert_eq!(attribute.attr_type(), &OID_X509_COMMON_NAME);
        assert!(
            common_name.is_none(),
            "device CSR has duplicate common name"
        );
        common_name = Some(attribute.as_str().expect("device CSR common name"));
    }
    assert_eq!(
        common_name,
        Some(expected.as_str()),
        "device CSR common name"
    );

    CsrPublicKey {
        point: spki.subject_public_key.data.to_vec(),
    }
}

fn oid_is(oid: &x509_parser::oid_registry::Oid<'_>, expected: &[u64]) -> bool {
    oid.iter()
        .map(|components| components.eq(expected.iter().copied()))
        .unwrap_or(false)
}
