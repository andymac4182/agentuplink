//! Trust material and CSR fingerprints for the guided guest enrollment.
//!
//! The enrollment command deliberately does not consult the host trust store
//! or the network.  It selects the four Amazon roots from the pinned Mozilla
//! bundle by their SPKI fingerprints, and emits them in the same order as the
//! deployment helper.  CSR fingerprints are computed over the complete DER
//! SubjectPublicKeyInfo, matching the relay's approval path.

use aws_lc_rs::digest::{SHA256, digest};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::pki_types::{CertificateSigningRequestDer, pem::PemObject};
use x509_parser::{
    certification_request::X509CertificationRequest, parse_x509_certificate, prelude::FromDer,
    time::ASN1Time,
};

const INVALID_ROOTS: &str = "compiled-in viewer roots are unavailable";
const INVALID_CSR: &str = "invalid certificate signing request";

// These are the SHA-256 digests of the complete DER SubjectPublicKeyInfo for
// Amazon Root CA 1 through 4.  Keep this ordering in step with
// deploy/aws/viewer_roots.py: the returned bundle is sent to the guest
// issuer, where order is part of the reproducible enrollment output.
const AMAZON_ROOT_SPKI_SHA256: [&str; 4] = [
    "fbe3018031f9586bcbf41727e417b7d1c45c2f47f93be372a17b96b50757d5a2",
    "7f4296fc5b6a4e3b35d3c369623e364ab1af381d8fa7121533c9d6c633ea2461",
    "36abc32656acfc645c61b71613c4bf21c787f5cabbee48348d58597803d7abc9",
    "f7ecded5c66047d28ed6466b543c40e0743abe81d109254dcf845d4c2c7853c5",
];

// Match the deployment helper's `openssl x509 -checkend 2764800` window.
const ROOT_MIN_REMAINING_SECONDS: i64 = 2_764_800;

// The roots are compiled into the binary.  The CSR input is bounded before
// handing it to the shared PEM decoder, and its decoded DER is bounded again.
const MAX_CSR_PEM_BYTES: usize = 64 * 1024;
const MAX_CSR_DER_BYTES: usize = 16 * 1024;

const CSR_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE REQUEST-----";

/// Return the pinned Amazon viewer roots as a PEM bundle.
pub(super) fn viewer_roots() -> Result<String, &'static str> {
    let now = ASN1Time::now();
    let future_timestamp = now
        .timestamp()
        .checked_add(ROOT_MIN_REMAINING_SECONDS)
        .ok_or(INVALID_ROOTS)?;
    let future = ASN1Time::from_timestamp(future_timestamp).map_err(|_| INVALID_ROOTS)?;

    let mut selected = [None; AMAZON_ROOT_SPKI_SHA256.len()];
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        let Ok((remainder, certificate)) = parse_x509_certificate(der.as_ref()) else {
            // An unrelated certificate in the Mozilla bundle must not make
            // the selected pins unusable.  A pinned certificate that cannot
            // be parsed is rejected below by the final completeness check.
            continue;
        };
        if !remainder.is_empty() {
            continue;
        }

        let key_digest = digest(&SHA256, certificate.public_key().raw);
        let Some(index) = AMAZON_ROOT_SPKI_SHA256
            .iter()
            .position(|expected| digest_matches(key_digest.as_ref(), expected))
        else {
            continue;
        };

        if selected[index].is_some()
            || !certificate.validity().is_valid_at(now)
            || !certificate.validity().is_valid_at(future)
        {
            return Err(INVALID_ROOTS);
        }
        selected[index] = Some(der);
    }

    if selected.iter().any(Option::is_none) {
        return Err(INVALID_ROOTS);
    }

    let mut bundle = String::new();
    for der in selected.into_iter().flatten() {
        append_certificate_pem(&mut bundle, der.as_ref())?;
    }
    Ok(bundle)
}

/// Return the uppercase SHA-256 fingerprint of a strict CSR's complete DER
/// SubjectPublicKeyInfo.  The issuer performs CSR profile and signature
/// validation before it approves this fingerprint.
pub(super) fn fingerprint(csr: &str) -> Result<String, &'static str> {
    let der = parse_csr_pem(csr)?;
    let (remainder, request) = X509CertificationRequest::from_der(&der).map_err(|_| INVALID_CSR)?;
    if !remainder.is_empty() {
        return Err(INVALID_CSR);
    }
    let spki = request.certification_request_info.subject_pki.raw;
    if spki.is_empty() {
        return Err(INVALID_CSR);
    }
    Ok(hex_upper(digest(&SHA256, spki).as_ref()))
}

fn digest_matches(digest: &[u8], expected: &str) -> bool {
    if digest.len() * 2 != expected.len() {
        return false;
    }
    digest
        .iter()
        .zip(expected.as_bytes().as_chunks::<2>().0)
        .all(|(byte, expected)| {
            hex_digit(*byte >> 4) == expected[0] && hex_digit(*byte & 0x0f) == expected[1]
        })
}

fn hex_digit(value: u8) -> u8 {
    match value {
        0..=9 => b'0' + value,
        10..=15 => b'a' + (value - 10),
        _ => unreachable!(),
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn append_certificate_pem(output: &mut String, der: &[u8]) -> Result<(), &'static str> {
    output.push_str("-----BEGIN CERTIFICATE-----\n");
    let encoded = STANDARD.encode(der);
    for line in encoded.as_bytes().chunks(64) {
        let line = std::str::from_utf8(line).map_err(|_| INVALID_ROOTS)?;
        output.push_str(line);
        output.push('\n');
    }
    output.push_str("-----END CERTIFICATE-----\n");
    Ok(())
}

fn parse_csr_pem(input: &str) -> Result<Vec<u8>, &'static str> {
    if input.len() > MAX_CSR_PEM_BYTES || !input.as_bytes().starts_with(CSR_BEGIN) {
        return Err(INVALID_CSR);
    }
    let mut sections = CertificateSigningRequestDer::pem_slice_iter(input.as_bytes());
    let der = sections
        .next()
        .ok_or(INVALID_CSR)?
        .map_err(|_| INVALID_CSR)?;
    // The input is one local CSR, not a PEM bundle.  The iterator exposes the
    // bytes after the first section so trailing text or another section is
    // rejected without reimplementing PEM/base64 parsing here.
    if !sections.remainder().is_empty() {
        return Err(INVALID_CSR);
    }
    let der = der.as_ref();
    if der.is_empty() || der.len() > MAX_CSR_DER_BYTES {
        return Err(INVALID_CSR);
    }
    Ok(der.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, DnType, KeyPair};

    fn csr() -> String {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("generate test key");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "device/test");
        params
            .serialize_request(&key)
            .expect("serialize test CSR")
            .pem()
            .expect("encode test CSR")
    }

    #[test]
    fn fingerprint_is_uppercase_spki_sha256() {
        let value = fingerprint(&csr()).expect("valid CSR");
        assert_eq!(value.len(), 64);
        assert!(
            value
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_lowercase())
        );
    }

    #[test]
    fn fingerprint_rejects_trailing_pem_data_and_invalid_input() {
        let mut with_trailing = csr();
        with_trailing.push('x');
        assert_eq!(fingerprint(&with_trailing), Err(INVALID_CSR));
        assert_eq!(fingerprint("not a CSR"), Err(INVALID_CSR));
    }

    #[test]
    fn viewer_roots_contains_exactly_the_four_pinned_certificates() {
        let bundle = viewer_roots().expect("pinned Mozilla roots are present");
        assert_eq!(bundle.matches("-----BEGIN CERTIFICATE-----").count(), 4);
        assert_eq!(bundle.matches("-----END CERTIFICATE-----").count(), 4);
    }
}
