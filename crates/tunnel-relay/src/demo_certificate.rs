//! Isolated certificate issuance for the local demo enrollment flow.
//!
//! This module deliberately accepts only the very small PKCS#10 profile made
//! by the tunnel client.  It is not a general certificate-signing service and
//! does not replace the relay's normal credential catalogue or proof of key
//! possession.

use std::{
    convert::TryFrom,
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyUsagePurpose,
    PublicKeyData, SanType, SerialNumber, SigningKey,
};
use sha2::{Digest, Sha256};
use uuid::{Uuid, Version};
use x509_parser::{
    oid_registry::{
        OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_SIG_ECDSA_WITH_SHA256, OID_X509_COMMON_NAME,
    },
    parse_x509_certificate,
    prelude::FromDer,
    time::ASN1Time,
    x509::{SubjectPublicKeyInfo, X509Name, X509Version},
};
use zeroize::Zeroizing;

const CSR_LABEL: &str = "CERTIFICATE REQUEST";
const CERTIFICATE_LABEL: &str = "CERTIFICATE";
const PRIVATE_KEY_LABEL: &str = "PRIVATE KEY";
const EC_PRIVATE_KEY_LABEL: &str = "EC PRIVATE KEY";
const ISSUER_COMMON_NAME: &str = "Agent Uplink demo enrollment CA";
const OID_ML_DSA_65: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 18];
const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1_952;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyAlgorithm {
    P256,
    MlDsa65,
}

/// Issuance profiles are deliberately selected by the isolated enrollment
/// settings. The default is the post-quantum profile; the classical profile is
/// an explicit CloudFront compatibility exception, not a general fallback.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize)]
pub(super) enum IssuanceProfile {
    #[default]
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    #[serde(rename = "cloudfront-classical-p256")]
    CloudFrontClassicalP256,
}

impl IssuanceProfile {
    fn accepts(self, algorithm: KeyAlgorithm) -> bool {
        matches!(
            (self, algorithm),
            (Self::MlDsa65, KeyAlgorithm::MlDsa65)
                | (Self::CloudFrontClassicalP256, KeyAlgorithm::P256)
        )
    }
}

impl KeyAlgorithm {
    fn rcgen(self) -> &'static rcgen::SignatureAlgorithm {
        match self {
            Self::P256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            Self::MlDsa65 => &rcgen::PKCS_ML_DSA_65,
        }
    }

    fn scheme(self) -> rustls::SignatureScheme {
        match self {
            Self::P256 => rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            Self::MlDsa65 => rustls::SignatureScheme::ML_DSA_65,
        }
    }
}

// These are deliberately conservative. They bound every allocation made by
// the PEM parser while leaving room for ML-DSA-65 CSR and CA material.
const MAX_PEM_INPUT: usize = 128 * 1024;
const MAX_CSR_DER: usize = 16 * 1024;
const MAX_CERTIFICATE_DER: usize = 64 * 1024;
const MAX_PRIVATE_KEY_DER: usize = 16 * 1024;

const INVALID_DEVICE: &str = "invalid device identifier";
const INVALID_CSR: &str = "invalid device CSR";
const INVALID_CSR_PROFILE: &str = "device CSR profile is not permitted";
const INVALID_FINGERPRINT: &str = "CSR fingerprint approval mismatch";
const INVALID_ISSUER: &str = "invalid demo issuer";
const INVALID_ISSUER_KEY: &str = "invalid demo issuer key";
const INVALID_TIME: &str = "invalid issuance time";
const INVALID_CERTIFICATE: &str = "issued certificate failed verification";

/// The public key carried by the accepted CSR, in the representation rcgen
/// needs when it signs a certificate for a key it did not generate itself.
struct CsrPublicKey {
    point: Vec<u8>,
    algorithm: KeyAlgorithm,
}

impl PublicKeyData for CsrPublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.algorithm.rcgen()
    }
}

struct ParsedCsr {
    fingerprint: String,
    public_key: CsrPublicKey,
    algorithm: KeyAlgorithm,
}

struct ParsedIssuer {
    valid_from: i64,
    pem: String,
    der: Vec<u8>,
    subject_public_key: Vec<u8>,
    subject_public_key_bits: Vec<u8>,
    algorithm: KeyAlgorithm,
}

/// Keep the issuer key behind rustls' validated AWS-LC signing-key boundary.
/// This accepts PKCS#8 and SEC1 P-256 PEM plus PKCS#8 ML-DSA-65 PEM while
/// rcgen only needs the public key bytes and a signing callback.
#[derive(Debug)]
struct RemoteIssuerKey {
    signer: Arc<dyn rustls::sign::SigningKey>,
    point: Vec<u8>,
    algorithm: KeyAlgorithm,
}

impl SigningKey for RemoteIssuerKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let signer = self
            .signer
            .choose_scheme(&[self.algorithm.scheme()])
            .ok_or(rcgen::Error::RemoteKeyError)?;
        signer
            .sign(message)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

impl PublicKeyData for RemoteIssuerKey {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.algorithm.rcgen()
    }
}

/// Inspect an exit-node CSR and return its uppercase SHA-256 SPKI
/// fingerprint.  The returned string is the exact approval value accepted by
/// [`issue`].
pub(super) fn inspect_for_profile(
    device: Uuid,
    csr: &str,
    profile: IssuanceProfile,
) -> Result<String, &'static str> {
    let _ = canonical_device_name(device)?;
    let parsed = parse_csr(device, csr)?;
    if !profile.accepts(parsed.algorithm) {
        return Err(INVALID_CSR_PROFILE);
    }
    Ok(parsed.fingerprint)
}

#[cfg(test)]
fn inspect(device: Uuid, csr: &str) -> Result<String, &'static str> {
    let _ = canonical_device_name(device)?;
    Ok(parse_csr(device, csr)?.fingerprint)
}

/// Issue a short-lived demo device certificate from a strictly validated CSR.
///
/// The returned PEM is a leaf-first chain containing the newly issued leaf and
/// the supplied issuer certificate.  This function validates the chain with
/// the same transport verifier used for device admission, but that check does
/// not prove possession of the leaf private key.
#[cfg(test)]
fn issue(
    device: Uuid,
    csr: &str,
    expected_fingerprint: &str,
    issuer_cert: &str,
    issuer_key: &str,
    now: i64,
) -> Result<(String, i64), &'static str> {
    issue_with_profile(
        device,
        csr,
        expected_fingerprint,
        issuer_cert,
        issuer_key,
        IssuanceProfile::default(),
        now,
    )
}

/// Issue using an explicitly selected demo profile. Classical P-256 issuance
/// is intentionally unavailable through [`issue`] and must be selected by the
/// dedicated CloudFront compatibility configuration.
pub(super) fn issue_with_profile(
    device: Uuid,
    csr: &str,
    expected_fingerprint: &str,
    issuer_cert: &str,
    issuer_key: &str,
    profile: IssuanceProfile,
    now: i64,
) -> Result<(String, i64), &'static str> {
    let device_name = canonical_device_name(device)?;
    let parsed_csr = parse_csr(device, csr)?;
    if expected_fingerprint != parsed_csr.fingerprint {
        return Err(INVALID_FINGERPRINT);
    }

    let now_minus_margin = now.checked_sub(15).ok_or(INVALID_TIME)?;
    let now_plus_lifetime = now.checked_add(3_585).ok_or(INVALID_TIME)?;
    let not_after =
        time::OffsetDateTime::from_unix_timestamp(now_plus_lifetime).map_err(|_| INVALID_TIME)?;
    let issued_at = ASN1Time::from_timestamp(now).map_err(|_| INVALID_TIME)?;
    let not_after_asn1 = ASN1Time::from_timestamp(now_plus_lifetime).map_err(|_| INVALID_TIME)?;

    let issuer_der = parse_single_pem(issuer_cert, &[CERTIFICATE_LABEL], MAX_CERTIFICATE_DER)
        .map_err(|_| INVALID_ISSUER)?;
    let parsed_issuer = validate_issuer(issuer_der, issued_at, not_after_asn1)?;
    // A freshly provisioned issuer may be younger than the clock-skew
    // allowance. Never backdate the leaf beyond its issuer's own lifetime.
    let not_before =
        time::OffsetDateTime::from_unix_timestamp(now_minus_margin.max(parsed_issuer.valid_from))
            .map_err(|_| INVALID_TIME)?;

    // The demo intentionally supports only two complete algorithm pairs. A
    // classical CA may issue only for a classical P-256 CSR, and a PQ CA may
    // issue only for an ML-DSA-65 CSR. In particular, do not silently create a
    // mixed classical/PQ chain when a caller supplies mismatched material.
    if parsed_csr.algorithm != parsed_issuer.algorithm || !profile.accepts(parsed_csr.algorithm) {
        return Err(INVALID_CSR_PROFILE);
    }

    let issuer_key_der = parse_single_pem(
        issuer_key,
        &[PRIVATE_KEY_LABEL, EC_PRIVATE_KEY_LABEL],
        MAX_PRIVATE_KEY_DER,
    )
    .map_err(|_| INVALID_ISSUER_KEY)?;
    // Keep the decoded private bytes in wipe-on-drop storage. The validated
    // AWS-LC provider owns its signing copy; this temporary is still erased on
    // every error path.
    let issuer_key_der = Zeroizing::new(issuer_key_der);
    let issuer_key = load_issuer_key(&issuer_key_der, &parsed_issuer)?;
    if issuer_key.algorithm != parsed_issuer.algorithm
        || issuer_key.subject_public_key_info() != parsed_issuer.subject_public_key
    {
        return Err(INVALID_ISSUER_KEY);
    }

    // Preserve the supplied issuer's complete distinguished name and key
    // identifier. This keeps the returned chain byte-for-byte anchored to the
    // operator's CA instead of synthesizing a look-alike issuer.
    let issuer_der = rustls::pki_types::CertificateDer::from(parsed_issuer.der.clone());
    let issuer =
        rcgen::Issuer::from_ca_cert_der(&issuer_der, &issuer_key).map_err(|_| INVALID_ISSUER)?;

    let mut leaf_params = CertificateParams::default();
    leaf_params.distinguished_name = distinguished_name(&device_name);
    leaf_params.subject_alt_names = vec![SanType::URI(
        format!("urn:agent-tunnel:device:{device_name}")
            .try_into()
            .map_err(|_| INVALID_CSR_PROFILE)?,
    )];
    leaf_params.is_ca = IsCa::ExplicitNoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    leaf_params.not_before = not_before;
    leaf_params.not_after = not_after;
    leaf_params.serial_number = Some(random_serial());

    let leaf = leaf_params
        .signed_by(&parsed_csr.public_key, &issuer)
        .map_err(|_| INVALID_CERTIFICATE)?;
    let leaf_der = rustls::pki_types::CertificateDer::from(leaf.der().to_vec());
    let ca = parsed_issuer.pem.as_bytes();
    let verifier = match profile {
        IssuanceProfile::MlDsa65 => {
            tunnel_transport::KeyProofVerifier::from_ml_dsa_65_client_ca_pem(ca)
        }
        IssuanceProfile::CloudFrontClassicalP256 => {
            tunnel_transport::KeyProofVerifier::from_client_ca_pem(ca)
        }
    }
    .map_err(|_| INVALID_CERTIFICATE)?;
    let now_system = UNIX_EPOCH
        .checked_add(Duration::from_secs(
            u64::try_from(now).map_err(|_| INVALID_TIME)?,
        ))
        .ok_or(INVALID_TIME)?;
    verifier
        // The issuer is the configured trust anchor.  Keep it in the returned
        // chain for clients, but present only the leaf so webpki does not
        // mistake the trust anchor for an intermediate.
        .verify_device_certificate_chain(std::slice::from_ref(&leaf_der), now_system)
        .map_err(|_| INVALID_CERTIFICATE)?;

    let mut chain = leaf.pem();
    chain.push_str(&parsed_issuer.pem);
    Ok((chain, now_plus_lifetime))
}

fn canonical_device_name(device: Uuid) -> Result<String, &'static str> {
    if device.is_nil() || device.get_version() != Some(Version::Random) {
        return Err(INVALID_DEVICE);
    }
    Ok(device.hyphenated().to_string())
}

fn distinguished_name(common_name: &str) -> DistinguishedName {
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common_name);
    name
}

fn parse_csr(device: Uuid, pem: &str) -> Result<ParsedCsr, &'static str> {
    let expected_name = canonical_device_name(device)?;
    let der = parse_single_pem(pem, &[CSR_LABEL], MAX_CSR_DER).map_err(|_| INVALID_CSR)?;
    let (remainder, csr) =
        x509_parser::certification_request::X509CertificationRequest::from_der(&der)
            .map_err(|_| INVALID_CSR)?;
    if !remainder.is_empty()
        || csr.certification_request_info.version != X509Version::V1
        || !csr.certification_request_info.attributes().is_empty()
    {
        return Err(INVALID_CSR_PROFILE);
    }
    let algorithm = classify_spki(&csr.certification_request_info.subject_pki)
        .map_err(|_| INVALID_CSR_PROFILE)?;
    if classify_signature_algorithm(&csr.signature_algorithm).map_err(|_| INVALID_CSR_PROFILE)?
        != algorithm
    {
        return Err(INVALID_CSR_PROFILE);
    }
    let point = csr
        .certification_request_info
        .subject_pki
        .subject_public_key
        .data
        .as_ref();
    if csr
        .certification_request_info
        .subject_pki
        .subject_public_key
        .unused_bits
        != 0
        || csr.signature_value.unused_bits != 0
    {
        return Err(INVALID_CSR_PROFILE);
    }
    match algorithm {
        KeyAlgorithm::P256 => csr.verify_signature().map_err(|_| INVALID_CSR)?,
        KeyAlgorithm::MlDsa65 => verify_mldsa65(
            point,
            csr.certification_request_info.raw,
            &csr.signature_value.data,
        )
        .map_err(|_| INVALID_CSR)?,
    }
    validate_single_name(
        &csr.certification_request_info.subject,
        &format!("device/{expected_name}"),
    )?;

    Ok(ParsedCsr {
        fingerprint: fingerprint(csr.certification_request_info.subject_pki.raw),
        public_key: CsrPublicKey {
            point: point.to_vec(),
            algorithm,
        },
        algorithm,
    })
}

fn classify_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<KeyAlgorithm, ()> {
    if spki.algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY {
        let parameters = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|value| value.as_oid().ok())
            .ok_or(())?;
        let point = spki.subject_public_key.data.as_ref();
        if parameters == OID_EC_P256
            && spki.subject_public_key.unused_bits == 0
            && point.len() == 65
            && point.first() == Some(&4)
        {
            return Ok(KeyAlgorithm::P256);
        }
        return Err(());
    }

    if oid_is(&spki.algorithm.algorithm, OID_ML_DSA_65)
        && spki.algorithm.parameters.is_none()
        && spki.subject_public_key.unused_bits == 0
        && spki.subject_public_key.data.len() == ML_DSA_65_PUBLIC_KEY_LEN
    {
        return Ok(KeyAlgorithm::MlDsa65);
    }
    Err(())
}

fn classify_signature_algorithm(
    algorithm: &x509_parser::x509::AlgorithmIdentifier<'_>,
) -> Result<KeyAlgorithm, ()> {
    if algorithm.algorithm == OID_SIG_ECDSA_WITH_SHA256 && algorithm.parameters.is_none() {
        return Ok(KeyAlgorithm::P256);
    }
    if oid_is(&algorithm.algorithm, OID_ML_DSA_65) && algorithm.parameters.is_none() {
        return Ok(KeyAlgorithm::MlDsa65);
    }
    Err(())
}

fn oid_is(oid: &x509_parser::oid_registry::Oid<'_>, expected: &[u64]) -> bool {
    oid.iter()
        .map(|components| components.eq(expected.iter().copied()))
        .unwrap_or(false)
}

fn verify_mldsa65(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), ()> {
    UnparsedPublicKey::new(&ML_DSA_65, public_key)
        .verify(message, signature)
        .map_err(|_| ())
}

fn validate_single_name(
    name: &X509Name<'_>,
    expected_common_name: &str,
) -> Result<(), &'static str> {
    let mut common_name = None;
    for attribute in name.iter_attributes() {
        if attribute.attr_type() != &OID_X509_COMMON_NAME || common_name.is_some() {
            return Err(INVALID_CSR_PROFILE);
        }
        let value = attribute.as_str().map_err(|_| INVALID_CSR_PROFILE)?;
        common_name = Some(value);
    }
    if common_name != Some(expected_common_name) {
        return Err(INVALID_CSR_PROFILE);
    }
    Ok(())
}

fn fingerprint(spki: &[u8]) -> String {
    let digest = Sha256::digest(spki);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02X}");
    }
    output
}

fn validate_issuer(
    der: Vec<u8>,
    valid_from: ASN1Time,
    valid_to: ASN1Time,
) -> Result<ParsedIssuer, &'static str> {
    let (remainder, certificate) = parse_x509_certificate(&der).map_err(|_| INVALID_ISSUER)?;
    if !remainder.is_empty()
        || certificate.signature_value.unused_bits != 0
        || certificate.tbs_certificate.issuer.as_raw()
            != certificate.tbs_certificate.subject.as_raw()
        || !certificate.validity().is_valid_at(valid_from)
        || !certificate.validity().is_valid_at(valid_to)
    {
        return Err(INVALID_ISSUER);
    }
    let public_algorithm = classify_spki(certificate.public_key()).map_err(|_| INVALID_ISSUER)?;
    let signature_algorithm = classify_signature_algorithm(&certificate.signature_algorithm)
        .map_err(|_| INVALID_ISSUER)?;
    let tbs_signature_algorithm =
        classify_signature_algorithm(&certificate.tbs_certificate.signature)
            .map_err(|_| INVALID_ISSUER)?;
    if public_algorithm != signature_algorithm || signature_algorithm != tbs_signature_algorithm {
        return Err(INVALID_ISSUER);
    }
    validate_single_name(&certificate.tbs_certificate.subject, ISSUER_COMMON_NAME)
        .map_err(|_| INVALID_ISSUER)?;
    match public_algorithm {
        KeyAlgorithm::P256 => certificate
            .verify_signature(None)
            .map_err(|_| INVALID_ISSUER)?,
        KeyAlgorithm::MlDsa65 => verify_mldsa65(
            certificate.public_key().subject_public_key.data.as_ref(),
            certificate.tbs_certificate.as_ref(),
            &certificate.signature_value.data,
        )
        .map_err(|_| INVALID_ISSUER)?,
    }

    let basic_constraints = certificate
        .basic_constraints()
        .map_err(|_| INVALID_ISSUER)?
        .ok_or(INVALID_ISSUER)?;
    if !basic_constraints.value.ca || basic_constraints.value.path_len_constraint != Some(0) {
        return Err(INVALID_ISSUER);
    }
    let key_usage = certificate
        .key_usage()
        .map_err(|_| INVALID_ISSUER)?
        .ok_or(INVALID_ISSUER)?;
    if !key_usage.value.key_cert_sign() {
        return Err(INVALID_ISSUER);
    }

    Ok(ParsedIssuer {
        valid_from: certificate.validity().not_before.timestamp(),
        pem: encode_pem(CERTIFICATE_LABEL, &der),
        subject_public_key: certificate.public_key().raw.to_vec(),
        subject_public_key_bits: certificate.public_key().subject_public_key.data.to_vec(),
        algorithm: public_algorithm,
        der,
    })
}

fn load_issuer_key(der: &[u8], issuer: &ParsedIssuer) -> Result<RemoteIssuerKey, &'static str> {
    let private_key =
        rustls::pki_types::PrivateKeyDer::try_from(der.to_vec()).map_err(|_| INVALID_ISSUER_KEY)?;
    let signer = rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(private_key)
        .map_err(|_| INVALID_ISSUER_KEY)?;
    let public_key = signer.public_key().ok_or(INVALID_ISSUER_KEY)?;
    if public_key.as_ref() != issuer.subject_public_key.as_slice() {
        return Err(INVALID_ISSUER_KEY);
    }
    let key = RemoteIssuerKey {
        signer,
        point: issuer.subject_public_key_bits.clone(),
        algorithm: issuer.algorithm,
    };
    if key.subject_public_key_info() != issuer.subject_public_key {
        return Err(INVALID_ISSUER_KEY);
    }
    Ok(key)
}

fn random_serial() -> SerialNumber {
    let mut bytes = *Uuid::new_v4().as_bytes();
    bytes[0] &= 0x7f;
    if bytes.iter().all(|byte| *byte == 0) {
        bytes[15] = 1;
    }
    SerialNumber::from(bytes.to_vec())
}

fn parse_single_pem(input: &str, labels: &[&str], max_der: usize) -> Result<Vec<u8>, ()> {
    if input.is_empty() || input.len() > MAX_PEM_INPUT || !input.is_ascii() {
        return Err(());
    }
    let (label, begin) = labels
        .iter()
        .find_map(|label| {
            let marker = format!("-----BEGIN {label}-----");
            input
                .strip_prefix(&marker)
                .map(|rest| (*label, (marker, rest)))
        })
        .ok_or(())?;
    let (_, mut rest) = begin;
    rest = rest
        .strip_prefix('\n')
        .or_else(|| rest.strip_prefix("\r\n"))
        .ok_or(())?;
    let end_marker = format!("-----END {label}-----");
    let end = rest.find(&end_marker).ok_or(())?;
    let body = &rest[..end];
    let suffix = &rest[end + end_marker.len()..];
    if !suffix.is_empty() && suffix != "\n" && suffix != "\r\n" {
        return Err(());
    }
    let mut encoded = Vec::with_capacity(body.len());
    for byte in body.bytes() {
        if byte == b'\n' || byte == b'\r' {
            continue;
        }
        if !byte.is_ascii_alphanumeric() && !matches!(byte, b'+' | b'/' | b'=') {
            return Err(());
        }
        encoded.push(byte);
    }
    if encoded.is_empty() {
        return Err(());
    }
    let decoded = BASE64.decode(encoded).map_err(|_| ())?;
    if decoded.is_empty() || decoded.len() > max_der {
        return Err(());
    }
    Ok(decoded)
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let encoded = BASE64.encode(der);
    let mut pem = String::with_capacity(encoded.len() + label.len() * 2 + 32);
    pem.push_str("-----BEGIN ");
    pem.push_str(label);
    pem.push_str("-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        // BASE64 only emits ASCII, so this conversion cannot fail.
        pem.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END ");
    pem.push_str(label);
    pem.push_str("-----\n");
    pem
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, KeyPair};

    fn issuer() -> (String, String) {
        issuer_from(0)
    }

    fn issuer_from(start: i64) -> (String, String) {
        let mut params = CertificateParams::default();
        params.not_before = time::OffsetDateTime::from_unix_timestamp(start).unwrap();
        params.distinguished_name = distinguished_name(ISSUER_COMMON_NAME);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("issuer key");
        let certificate = params.self_signed(&key).expect("issuer certificate");
        (certificate.pem(), key.serialize_pem())
    }

    fn mldsa_issuer_from(start: i64) -> (String, String) {
        let mut params = CertificateParams::default();
        params.not_before = time::OffsetDateTime::from_unix_timestamp(start).unwrap();
        params.distinguished_name = distinguished_name(ISSUER_COMMON_NAME);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("ML-DSA issuer key");
        let certificate = params.self_signed(&key).expect("ML-DSA issuer certificate");
        (certificate.pem(), key.serialize_pem())
    }

    fn csr(device: Uuid) -> (String, String) {
        csr_with_algorithm(device, &rcgen::PKCS_ECDSA_P256_SHA256)
    }

    fn mldsa_csr(device: Uuid) -> (String, String) {
        csr_with_algorithm(device, &rcgen::PKCS_ML_DSA_65)
    }

    fn csr_with_algorithm(
        device: Uuid,
        algorithm: &'static rcgen::SignatureAlgorithm,
    ) -> (String, String) {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(
            DnType::CommonName,
            format!("device/{}", device.hyphenated()),
        );
        let key = KeyPair::generate_for(algorithm).expect("device key");
        let request = params.serialize_request(&key).expect("CSR");
        (request.pem().expect("CSR PEM"), key.serialize_pem())
    }

    #[test]
    fn inspect_returns_the_approved_uppercase_spki_fingerprint() {
        let device = Uuid::new_v4();
        let (request, _) = csr(device);
        let fingerprint = inspect(device, &request).expect("inspect");
        assert_eq!(fingerprint.len(), 64);
        assert!(
            fingerprint
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_lowercase())
        );
    }

    #[test]
    fn first_issuance_uses_only_the_available_clock_skew_allowance() {
        let device = Uuid::new_v4();
        let (request, _) = csr(device);
        let fingerprint = inspect(device, &request).unwrap();
        let now = 1_700_000_000;
        let (ca, key) = issuer_from(now);
        let sign = |at| {
            issue_with_profile(
                device,
                &request,
                &fingerprint,
                &ca,
                &key,
                IssuanceProfile::CloudFrontClassicalP256,
                at,
            )
        };
        assert!(sign(now - 1).is_err());
        let (chain, _) = sign(now).expect("immediate enrollment");
        let (_, leaf) = x509_parser::pem::parse_x509_pem(chain.as_bytes()).unwrap();
        let validity = leaf.parse_x509().unwrap().validity().clone();
        assert_eq!(validity.not_before.timestamp(), now);
        assert!(validity.not_after.timestamp() - validity.not_before.timestamp() <= 3600);
    }

    #[test]
    fn issue_emits_a_verified_leaf_and_expiry() {
        let device = Uuid::new_v4();
        let (request, _) = csr(device);
        let (issuer_cert, issuer_key) = issuer();
        let approval = inspect(device, &request).expect("inspect");
        let now = 1_700_000_000;
        let (chain, expiry) = issue_with_profile(
            device,
            &request,
            &approval,
            &issuer_cert,
            &issuer_key,
            IssuanceProfile::CloudFrontClassicalP256,
            now,
        )
        .expect("issue");
        assert_eq!(expiry, now + 3_585);
        assert!(chain.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert_eq!(chain.matches("-----BEGIN CERTIFICATE-----").count(), 2);
    }

    #[test]
    fn rejects_approval_key_subject_and_trailing_data_mismatches() {
        let device = Uuid::new_v4();
        let (request, _) = csr(device);
        assert!(inspect(device, &(request.clone() + "junk")).is_err());
        assert!(inspect(device, &request).is_ok());
        assert!(inspect(Uuid::new_v4(), &request).is_err());
        let (issuer_cert, issuer_key) = issuer();
        assert!(
            issue_with_profile(
                device,
                &request,
                "00",
                &issuer_cert,
                &issuer_key,
                IssuanceProfile::CloudFrontClassicalP256,
                1_700_000_000,
            )
            .is_err()
        );
        let (_, wrong_key) = issuer();
        let approval = inspect(device, &request).expect("inspect");
        assert!(
            issue_with_profile(
                device,
                &request,
                &approval,
                &issuer_cert,
                &wrong_key,
                IssuanceProfile::CloudFrontClassicalP256,
                1_700_000_000,
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_requested_extensions() {
        let device = Uuid::new_v4();
        let mut params = CertificateParams::default();
        params.distinguished_name.push(
            DnType::CommonName,
            format!("device/{}", device.hyphenated()),
        );
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:device:{device}")
                .try_into()
                .expect("URI"),
        ));
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("device key");
        let request = params
            .serialize_request(&key)
            .expect("CSR")
            .pem()
            .expect("CSR PEM");
        assert!(inspect(device, &request).is_err());
    }

    #[test]
    fn issue_supports_a_matching_ml_dsa_65_pair() {
        let device = Uuid::new_v4();
        let (request, _) = mldsa_csr(device);
        let (issuer_cert, issuer_key) = mldsa_issuer_from(1_700_000_000);
        let approval = inspect(device, &request).expect("inspect ML-DSA CSR");
        let (chain, expiry) = issue(
            device,
            &request,
            &approval,
            &issuer_cert,
            &issuer_key,
            1_700_000_000,
        )
        .expect("issue ML-DSA certificate");
        assert_eq!(expiry, 1_700_003_585);
        assert_eq!(chain.matches("-----BEGIN CERTIFICATE-----").count(), 2);
        let (_, leaf) = x509_parser::pem::parse_x509_pem(chain.as_bytes()).unwrap();
        let leaf = leaf.parse_x509().unwrap();
        assert!(oid_is(
            &leaf.public_key().algorithm.algorithm,
            OID_ML_DSA_65
        ));
        assert_eq!(
            leaf.public_key().subject_public_key.data.len(),
            ML_DSA_65_PUBLIC_KEY_LEN
        );
    }

    #[test]
    fn classical_issuance_requires_an_explicit_profile() {
        let device = Uuid::new_v4();
        let (request, _) = csr(device);
        let (issuer_cert, issuer_key) = issuer();
        let approval = inspect(device, &request).expect("inspect");
        let now = 1_700_000_000;
        assert!(issue(device, &request, &approval, &issuer_cert, &issuer_key, now).is_err());
        assert!(
            issue_with_profile(
                device,
                &request,
                &approval,
                &issuer_cert,
                &issuer_key,
                IssuanceProfile::CloudFrontClassicalP256,
                now,
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_mixed_classical_and_ml_dsa_pairs() {
        let device = Uuid::new_v4();
        let (classical_request, _) = csr(device);
        let (pqc_request, _) = mldsa_csr(device);
        let (classical_ca, classical_key) = issuer();
        let (pqc_ca, pqc_key) = mldsa_issuer_from(0);
        let now = 1_700_000_000;
        let classical_approval = inspect(device, &classical_request).unwrap();
        let pqc_approval = inspect(device, &pqc_request).unwrap();
        for (request, allowed, denied) in [
            (
                &pqc_request,
                IssuanceProfile::MlDsa65,
                IssuanceProfile::CloudFrontClassicalP256,
            ),
            (
                &classical_request,
                IssuanceProfile::CloudFrontClassicalP256,
                IssuanceProfile::MlDsa65,
            ),
        ] {
            assert!(inspect_for_profile(device, request, allowed).is_ok());
            assert_eq!(
                inspect_for_profile(device, request, denied),
                Err(INVALID_CSR_PROFILE)
            );
        }

        assert!(
            issue(
                device,
                &pqc_request,
                &pqc_approval,
                &classical_ca,
                &classical_key,
                now,
            )
            .is_err()
        );
        assert!(
            issue(
                device,
                &classical_request,
                &classical_approval,
                &pqc_ca,
                &pqc_key,
                now,
            )
            .is_err()
        );
    }
}
