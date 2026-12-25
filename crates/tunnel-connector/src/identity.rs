//! What a relay checks when a device joins, and what a device proves.
//!
//! A device makes its key itself and sends a signed PKCS#10 request, so the
//! relay never sees a private key.  The secret of the connector token says
//! which device it may be; the request says which key it has.

use std::fmt;

use aws_lc_rs::{
    digest::{SHA256, digest},
    signature::{ML_DSA_65, UnparsedPublicKey},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use uuid::Uuid;
use x509_parser::{
    certification_request::X509CertificationRequest, oid_registry::Oid, pem::parse_x509_pem,
    prelude::FromDer, x509::AlgorithmIdentifier,
};
use zeroize::Zeroizing;

use crate::token::SECRET_LEN;

/// The largest request a relay reads.  An ML-DSA-65 one takes about 7 KiB.
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;

const OID_ML_DSA_65: [u64; 9] = [2, 16, 840, 1, 101, 3, 4, 3, 18];

/// The bearer credential a connector presents when it joins.  The secret
/// itself is never sent.
#[must_use]
pub fn enrollment_bearer(secret: &[u8; SECRET_LEN]) -> Zeroizing<String> {
    let mut message = Zeroizing::new(b"agent-uplink connector enrollment v1:".to_vec());
    message.extend_from_slice(secret);
    Zeroizing::new(URL_SAFE_NO_PAD.encode(digest(&SHA256, &message)))
}

/// One DER certificate as PEM.
#[must_use]
pub fn certificate_pem(der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    let mut rest = body.as_str();
    while !rest.is_empty() {
        let (line, tail) = rest.split_at(rest.len().min(64));
        pem.push_str(line);
        pem.push('\n');
        rest = tail;
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

/// A device's request for a certificate, signed with the key it names.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceRequest {
    /// The raw ML-DSA-65 public key.
    pub public_key: Vec<u8>,
    /// Lower-case SHA-256 of the key's `SubjectPublicKeyInfo`, as the
    /// catalog names keys.
    pub fingerprint: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceRequestError;

impl fmt::Display for DeviceRequestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("not a certificate request that this device signed")
    }
}

impl std::error::Error for DeviceRequestError {}

fn is_ml_dsa_65(algorithm: &AlgorithmIdentifier<'_>) -> bool {
    let is_oid = |oid: &Oid<'_>| oid.iter().is_some_and(|parts| parts.eq(OID_ML_DSA_65));
    is_oid(&algorithm.algorithm) && algorithm.parameters.is_none()
}

impl DeviceRequest {
    /// Check a PEM request.  Only the key is taken from it: the relay writes
    /// the certificate's names and uses itself.
    ///
    /// # Errors
    /// Anything but one request of `device`, signed with its ML-DSA-65 key.
    pub fn verify(device: Uuid, pem: &str) -> Result<Self, DeviceRequestError> {
        if pem.len() > MAX_REQUEST_BYTES {
            return Err(DeviceRequestError);
        }
        let (rest, pem) = parse_x509_pem(pem.as_bytes()).map_err(|_| DeviceRequestError)?;
        if pem.label != "CERTIFICATE REQUEST" || !rest.trim_ascii().is_empty() {
            return Err(DeviceRequestError);
        }
        let (rest, request) =
            X509CertificationRequest::from_der(&pem.contents).map_err(|_| DeviceRequestError)?;
        let info = &request.certification_request_info;
        let key = &info.subject_pki.subject_public_key;
        let name = format!("device/{device}");
        let mut names = info.subject.iter_common_name();
        let named = names.next().and_then(|name| name.as_str().ok()) == Some(name.as_str())
            && names.next().is_none();
        if !rest.is_empty()
            || !named
            || !is_ml_dsa_65(&info.subject_pki.algorithm)
            || !is_ml_dsa_65(&request.signature_algorithm)
            || key.unused_bits != 0
            || request.signature_value.unused_bits != 0
        {
            return Err(DeviceRequestError);
        }
        UnparsedPublicKey::new(&ML_DSA_65, &key.data)
            .verify(info.raw, &request.signature_value.data)
            .map_err(|_| DeviceRequestError)?;
        Ok(Self {
            public_key: key.data.to_vec(),
            fingerprint: digest(&SHA256, info.subject_pki.raw)
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, DnType, KeyPair};

    use super::*;

    const DEVICE: Uuid = Uuid::from_u128(7);

    fn request(name: &str, algorithm: &'static rcgen::SignatureAlgorithm) -> (KeyPair, String) {
        let key = KeyPair::generate_for(algorithm).expect("key");
        let mut params = CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        let pem = params.serialize_request(&key).expect("request");
        let pem = pem.pem().expect("PEM");
        (key, pem)
    }

    #[test]
    fn a_device_shows_which_key_it_has() {
        let (key, pem) = request(&format!("device/{DEVICE}"), &rcgen::PKCS_ML_DSA_65);
        let verified = DeviceRequest::verify(DEVICE, &pem).expect("verified");
        assert_eq!(verified.public_key, key.public_key_raw());
        assert_eq!(verified.fingerprint.len(), 64);
    }

    #[test]
    fn a_request_is_for_one_device_and_one_kind_of_key() {
        let name = format!("device/{DEVICE}");
        let (_, pem) = request(&name, &rcgen::PKCS_ML_DSA_65);
        assert!(DeviceRequest::verify(Uuid::from_u128(8), &pem).is_err());
        assert!(DeviceRequest::verify(DEVICE, &format!("{pem}{pem}")).is_err());
        let (_, classical) = request(&name, &rcgen::PKCS_ECDSA_P256_SHA256);
        assert!(DeviceRequest::verify(DEVICE, &classical).is_err());
    }

    #[test]
    fn a_changed_request_is_refused() {
        let (_, pem) = request(&format!("device/{DEVICE}"), &rcgen::PKCS_ML_DSA_65);
        let (_, parsed) = parse_x509_pem(pem.as_bytes()).expect("PEM");
        let mut der = parsed.contents;
        // Inside the signature, which ends the request.
        let last = der.len() - 40;
        der[last] ^= 1;
        let changed = certificate_pem(&der).replace("CERTIFICATE-----", "CERTIFICATE REQUEST-----");
        assert!(DeviceRequest::verify(DEVICE, &changed).is_err());
    }

    #[test]
    fn the_enrollment_credential_is_not_the_secret() {
        let secret = [3; SECRET_LEN];
        assert_ne!(*enrollment_bearer(&secret), URL_SAFE_NO_PAD.encode(secret));
    }
}
