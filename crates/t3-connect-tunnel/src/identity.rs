//! What both ends derive from a connector secret.
//!
//! The secret is never used directly.  One digest is the bearer credential of
//! the enrollment request, the other the seed of the ML-DSA-65 key a
//! connector proves on every device socket, so a leaked enrollment credential
//! does not reveal the key.

use aws_lc_rs::digest::{Context, SHA256};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

use crate::token::SECRET_LEN;

/// `PrivateKeyInfo` of an ML-DSA-65 key in the RFC 9881 seed form, up to the
/// 32 seed bytes.
const ML_DSA_65_SEED_PKCS8: [u8; 22] = [
    0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x03, 0x12, 0x04, 0x22, 0x80, 0x20,
];

fn derive(label: &str, secret: &[u8; SECRET_LEN]) -> Zeroizing<[u8; 32]> {
    let mut context = Context::new(&SHA256);
    context.update(label.as_bytes());
    context.update(secret);
    let mut out = Zeroizing::new([0_u8; 32]);
    out.copy_from_slice(context.finish().as_ref());
    out
}

/// The bearer credential a connector presents when it asks for its
/// configuration.
#[must_use]
pub fn enrollment_bearer(secret: &[u8; SECRET_LEN]) -> Zeroizing<String> {
    let digest = derive("t3-connect connector enrollment v1:", secret);
    Zeroizing::new(URL_SAFE_NO_PAD.encode(&digest[..]))
}

/// The connector's ML-DSA-65 device key as PKCS#8 PEM.
#[must_use]
pub fn device_key_pem(secret: &[u8; SECRET_LEN]) -> Zeroizing<String> {
    let seed = derive("t3-connect connector device key v1:", secret);
    let mut der = Zeroizing::new(ML_DSA_65_SEED_PKCS8.to_vec());
    der.extend_from_slice(&seed[..]);
    armor("PRIVATE KEY", &der)
}

/// One DER certificate as PEM.
#[must_use]
pub fn certificate_pem(der: &[u8]) -> String {
    armor("CERTIFICATE", der).to_string()
}

fn armor(label: &str, der: &[u8]) -> Zeroizing<String> {
    let body = Zeroizing::new(STANDARD.encode(der));
    // Sized once, so growing never leaves a copy of a key behind.
    let mut pem = Zeroizing::new(String::with_capacity(body.len() + body.len() / 64 + 80));
    pem.push_str(&format!("-----BEGIN {label}-----\n"));
    let mut rest = body.as_str();
    while !rest.is_empty() {
        let (line, tail) = rest.split_at(rest.len().min(64));
        pem.push_str(line);
        pem.push('\n');
        rest = tail;
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_is_a_stable_ml_dsa_65_key() {
        let pem = device_key_pem(&[3; SECRET_LEN]);
        let key = rcgen::KeyPair::from_pem(&pem).expect("a key rcgen reads");
        assert!(key.is_compatible(&rcgen::PKCS_ML_DSA_65));
        let again = rcgen::KeyPair::from_pem(&device_key_pem(&[3; SECRET_LEN])).expect("key");
        assert_eq!(key.public_key_raw(), again.public_key_raw());
        let other = rcgen::KeyPair::from_pem(&device_key_pem(&[4; SECRET_LEN])).expect("key");
        assert_ne!(key.public_key_raw(), other.public_key_raw());
    }

    #[test]
    fn the_enrollment_credential_is_not_the_secret() {
        let secret = [3; SECRET_LEN];
        assert_ne!(*enrollment_bearer(&secret), URL_SAFE_NO_PAD.encode(secret));
    }
}
