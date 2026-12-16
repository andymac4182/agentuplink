//! Device-bound, hardware-backed signing keys for enrollment and mTLS.
//!
//! [`HardwareKey`] deliberately keeps provider-specific key handles and
//! opaque references behind this portable API. A reference returned by
//! [`HardwareKey::create`] contains no exportable private key or PEM encoding.
//! It is a bounded, platform-tagged envelope around the provider's opaque
//! reference and the public key that must be returned when it is reopened.

#![deny(unsafe_code)]

use std::fmt;
use std::sync::Arc;

use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("no supported hardware key provider is available")]
    Unavailable,
    #[error("invalid device key reference")]
    InvalidReference,
    #[error("the hardware key operation failed")]
    OperationFailed,
}

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
#[allow(unsafe_code)]
mod platform;
#[cfg(target_os = "windows")]
#[path = "windows.rs"]
#[allow(unsafe_code)]
mod platform;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
mod platform {
    use super::Error;

    pub(super) struct Key;

    impl Key {
        #[allow(dead_code)]
        pub(super) fn create() -> Result<(Self, Vec<u8>), Error> {
            Err(Error::Unavailable)
        }

        #[allow(dead_code)]
        pub(super) fn open(_reference: &[u8]) -> Result<Self, Error> {
            Err(Error::Unavailable)
        }

        #[allow(dead_code)]
        pub(super) fn public_key(&self) -> Result<Vec<u8>, Error> {
            Err(Error::Unavailable)
        }

        #[allow(dead_code)]
        pub(super) fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, Error> {
            Err(Error::Unavailable)
        }
    }
}

const REFERENCE_MAGIC: &[u8] = b"AGENTUPLINK-HARDWARE-P256\0";
const REFERENCE_VERSION: u8 = 1;
const REFERENCE_PLATFORM_MACOS: u8 = 1;
const REFERENCE_PLATFORM_WINDOWS: u8 = 2;
const REFERENCE_PLATFORM_LINUX: u8 = 3;
const MAX_REFERENCE_BYTES: usize = 8 * 1024;
const PUBLIC_KEY_BYTES: usize = 65;
#[cfg(any(target_os = "windows", test))]
const P1363_SIGNATURE_BYTES: usize = 64;

const SELF_TEST_MESSAGE: &[u8] = b"agent-uplink hardware-key self-test v1";

/// A device-bound P-256 signing key.
///
/// The private key is owned by the selected platform provider. `Debug` never
/// prints the provider handle, opaque reference, or any key bytes.
pub struct HardwareKey {
    inner: Arc<Inner>,
}

struct Inner {
    key: platform::Key,
    public_key: [u8; PUBLIC_KEY_BYTES],
    spki: Vec<u8>,
    provider: &'static str,
}

impl fmt::Debug for HardwareKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HardwareKey")
            .field("provider", &self.provider())
            .finish_non_exhaustive()
    }
}

impl HardwareKey {
    /// Generate a new provider key and return its bounded opaque reference.
    pub fn create() -> Result<(Self, Vec<u8>), Error> {
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            let (key, provider_reference) = platform::Key::create()?;
            let provider_reference = Zeroizing::new(provider_reference);
            let (inner, public_key) = build_inner(key, None)?;
            let reference =
                encode_reference(platform_tag(), provider_reference.as_slice(), &public_key)?;
            #[cfg(target_os = "windows")]
            let inner = Inner {
                key: inner.key.retain(),
                ..inner
            };
            Ok((
                Self {
                    inner: Arc::new(inner),
                },
                reference,
            ))
        }

        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            Err(Error::Unavailable)
        }
    }

    /// Reopen a provider key from a reference produced by [`Self::create`].
    pub fn open(reference: &[u8]) -> Result<Self, Error> {
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = reference;
            Err(Error::Unavailable)
        }

        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            let parsed = parse_reference(reference)?;
            if parsed.platform != platform_tag() {
                return Err(Error::InvalidReference);
            }

            let provider_reference = parsed.provider_reference;
            let key = platform::Key::open(provider_reference.as_slice())?;
            let (inner, _) = build_inner(key, Some(&parsed.public_key))?;
            Ok(Self {
                inner: Arc::new(inner),
            })
        }
    }

    /// Return the provider selected for this key.
    pub fn provider(&self) -> &'static str {
        self.inner.provider
    }

    /// Delete the provider key where the provider supports explicit deletion.
    ///
    /// Secure Enclave and TPM references are non-persistent handles or wrapped
    /// blobs, so dropping those keys is the complete operation. Windows CNG
    /// keys are persisted and are deleted only when no signing trait object is
    /// still holding a reference to this key.
    pub fn delete(self) -> Result<(), Error> {
        #[cfg(target_os = "windows")]
        {
            let inner = Arc::try_unwrap(self.inner).map_err(|_| Error::OperationFailed)?;
            inner.key.delete()
        }

        #[cfg(not(target_os = "windows"))]
        {
            drop(self);
            Ok(())
        }
    }
}

// rcgen 0.14 folded the old `RemoteKeyPair` trait into its public
// `SigningKey`/`PublicKeyData` pair.  Keep the provider handle opaque while
// exposing only the public P-256 point and a signing operation to the CSR
// encoder.  In particular, `der_bytes` is the public point, never the
// provider reference or a private-key encoding.
impl rcgen::PublicKeyData for HardwareKey {
    fn der_bytes(&self) -> &[u8] {
        &self.inner.public_key
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for HardwareKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        sign_and_verify(&self.inner, message).map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

impl rustls::sign::SigningKey for HardwareKey {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        if offered.contains(&rustls::SignatureScheme::ECDSA_NISTP256_SHA256) {
            Some(Box::new(HardwareSigner {
                inner: Arc::clone(&self.inner),
            }))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        Some(rustls::pki_types::SubjectPublicKeyInfoDer::from(
            self.inner.spki.as_slice(),
        ))
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ECDSA
    }
}

struct HardwareSigner {
    inner: Arc<Inner>,
}

impl fmt::Debug for HardwareSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HardwareSigner")
            .field("provider", &self.inner.provider)
            .finish_non_exhaustive()
    }
}

impl rustls::sign::Signer for HardwareSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        sign_and_verify(&self.inner, message)
            .map_err(|_| rustls::Error::General("hardware key signing failed".to_owned()))
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

fn build_inner(
    key: platform::Key,
    expected_public_key: Option<&[u8; PUBLIC_KEY_BYTES]>,
) -> Result<(Inner, [u8; PUBLIC_KEY_BYTES]), Error> {
    let public_key = public_key_array(&key.public_key()?)?;
    if expected_public_key.is_some_and(|expected| expected != &public_key) {
        return Err(Error::InvalidReference);
    }

    let spki = rustls::sign::public_key_to_spki(&rustls::pki_types::alg_id::ECDSA_P256, public_key);
    let inner = Inner {
        key,
        public_key,
        spki: spki.as_ref().to_vec(),
        provider: provider_name(),
    };
    self_test(&inner)?;
    Ok((inner, public_key))
}

fn sign_and_verify(inner: &Inner, message: &[u8]) -> Result<Vec<u8>, Error> {
    let signature = inner.key.sign(message)?;
    if !is_strict_ecdsa_der(&signature) {
        return Err(Error::OperationFailed);
    }

    ring::signature::UnparsedPublicKey::new(
        &ring::signature::ECDSA_P256_SHA256_ASN1,
        inner.public_key,
    )
    .verify(message, &signature)
    .map_err(|_| Error::OperationFailed)?;
    Ok(signature)
}

fn self_test(inner: &Inner) -> Result<(), Error> {
    sign_and_verify(inner, SELF_TEST_MESSAGE).map(|_| ())
}

fn public_key_array(public_key: &[u8]) -> Result<[u8; PUBLIC_KEY_BYTES], Error> {
    if public_key.len() != PUBLIC_KEY_BYTES || public_key.first() != Some(&0x04) {
        return Err(Error::OperationFailed);
    }
    public_key.try_into().map_err(|_| Error::OperationFailed)
}

fn platform_tag() -> u8 {
    #[cfg(target_os = "macos")]
    {
        return REFERENCE_PLATFORM_MACOS;
    }
    #[cfg(target_os = "windows")]
    {
        return REFERENCE_PLATFORM_WINDOWS;
    }
    #[cfg(target_os = "linux")]
    {
        return REFERENCE_PLATFORM_LINUX;
    }
    #[allow(unreachable_code)]
    0
}

fn provider_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        return "macos-secure-enclave";
    }
    #[cfg(target_os = "windows")]
    {
        return "windows-platform-crypto-provider";
    }
    #[cfg(target_os = "linux")]
    {
        return "linux-tpm2";
    }
    #[allow(unreachable_code)]
    "unsupported"
}

struct ParsedReference {
    platform: u8,
    provider_reference: Zeroizing<Vec<u8>>,
    public_key: [u8; PUBLIC_KEY_BYTES],
}

fn encode_reference(
    platform: u8,
    provider_reference: &[u8],
    public_key: &[u8; PUBLIC_KEY_BYTES],
) -> Result<Vec<u8>, Error> {
    if !is_known_platform(platform)
        || provider_reference.is_empty()
        || provider_reference.len() > u16::MAX as usize
        || public_key[0] != 0x04
    {
        return Err(Error::OperationFailed);
    }

    let total = REFERENCE_MAGIC
        .len()
        .checked_add(1 + 1 + 2)
        .and_then(|length| length.checked_add(provider_reference.len()))
        .and_then(|length| length.checked_add(PUBLIC_KEY_BYTES))
        .ok_or(Error::OperationFailed)?;
    if total > MAX_REFERENCE_BYTES {
        return Err(Error::OperationFailed);
    }

    let mut encoded = Vec::with_capacity(total);
    encoded.extend_from_slice(REFERENCE_MAGIC);
    encoded.push(REFERENCE_VERSION);
    encoded.push(platform);
    encoded.extend_from_slice(&(provider_reference.len() as u16).to_be_bytes());
    encoded.extend_from_slice(provider_reference);
    encoded.extend_from_slice(public_key);
    Ok(encoded)
}

fn parse_reference(reference: &[u8]) -> Result<ParsedReference, Error> {
    let fixed_prefix = REFERENCE_MAGIC.len() + 1 + 1 + 2;
    if reference.len() > MAX_REFERENCE_BYTES
        || reference.len() < fixed_prefix + PUBLIC_KEY_BYTES
        || !reference.starts_with(REFERENCE_MAGIC)
    {
        return Err(Error::InvalidReference);
    }

    let mut cursor = REFERENCE_MAGIC.len();
    if reference[cursor] != REFERENCE_VERSION {
        return Err(Error::InvalidReference);
    }
    cursor += 1;

    let platform = reference[cursor];
    cursor += 1;
    if !is_known_platform(platform) {
        return Err(Error::InvalidReference);
    }

    let provider_length = u16::from_be_bytes([reference[cursor], reference[cursor + 1]]) as usize;
    cursor += 2;
    if provider_length == 0 {
        return Err(Error::InvalidReference);
    }

    let provider_end = cursor
        .checked_add(provider_length)
        .ok_or(Error::InvalidReference)?;
    let public_end = provider_end
        .checked_add(PUBLIC_KEY_BYTES)
        .ok_or(Error::InvalidReference)?;
    if public_end != reference.len() {
        return Err(Error::InvalidReference);
    }

    let provider_reference = Zeroizing::new(reference[cursor..provider_end].to_vec());
    let public_key = public_key_array(&reference[provider_end..public_end])
        .map_err(|_| Error::InvalidReference)?;
    Ok(ParsedReference {
        platform,
        provider_reference,
        public_key,
    })
}

fn is_known_platform(platform: u8) -> bool {
    matches!(
        platform,
        REFERENCE_PLATFORM_MACOS | REFERENCE_PLATFORM_WINDOWS | REFERENCE_PLATFORM_LINUX
    )
}

impl HardwareKey {
    /// Classify a file without ever passing a damaged or mixed envelope
    /// on to a permissive PEM reader. Opening still validates every field.
    pub fn contains_marker(bytes: &[u8]) -> bool {
        bytes
            .windows(REFERENCE_MAGIC.len())
            .any(|item| item == REFERENCE_MAGIC)
    }

    /// Return whether `reference` is a complete, well-formed hardware-key
    /// reference envelope. This performs no provider I/O.
    pub fn is_reference(reference: &[u8]) -> bool {
        parse_reference(reference).is_ok()
    }
}

/// Convert the fixed-width Windows CNG IEEE-P1363 ECDSA signature to strict
/// DER. The helper is shared by the Windows provider and its pure tests.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn p1363_to_der(signature: &[u8]) -> Result<Vec<u8>, Error> {
    if signature.len() != P1363_SIGNATURE_BYTES {
        return Err(Error::OperationFailed);
    }
    let r = der_integer(&signature[..P1363_SIGNATURE_BYTES / 2])?;
    let s = der_integer(&signature[P1363_SIGNATURE_BYTES / 2..])?;
    let body_length = 2usize
        .checked_add(r.len())
        .and_then(|length| length.checked_add(2))
        .and_then(|length| length.checked_add(s.len()))
        .ok_or(Error::OperationFailed)?;
    if body_length >= 0x80 {
        return Err(Error::OperationFailed);
    }

    let mut der = Vec::with_capacity(body_length + 2);
    der.push(0x30);
    der.push(body_length as u8);
    der.push(0x02);
    der.push(r.len() as u8);
    der.extend_from_slice(&r);
    der.push(0x02);
    der.push(s.len() as u8);
    der.extend_from_slice(&s);
    if !is_strict_ecdsa_der(&der) {
        return Err(Error::OperationFailed);
    }
    Ok(der)
}

#[cfg(any(target_os = "windows", test))]
fn der_integer(value: &[u8]) -> Result<Vec<u8>, Error> {
    let first_nonzero = value
        .iter()
        .position(|byte| *byte != 0)
        .ok_or(Error::OperationFailed)?;
    let value = &value[first_nonzero..];
    let needs_padding = value[0] & 0x80 != 0;
    let mut result = Vec::with_capacity(value.len() + usize::from(needs_padding));
    if needs_padding {
        result.push(0);
    }
    result.extend_from_slice(value);
    Ok(result)
}

fn is_strict_ecdsa_der(signature: &[u8]) -> bool {
    if !(8..=72).contains(&signature.len()) || signature.first() != Some(&0x30) {
        return false;
    }

    let mut cursor = 1;
    let Some(sequence_length) = read_short_der_length(signature, &mut cursor) else {
        return false;
    };
    if sequence_length != signature.len() - cursor {
        return false;
    }
    let sequence_end = cursor + sequence_length;

    let Some(r) = read_der_tlv(signature, &mut cursor, 0x02) else {
        return false;
    };
    let Some(s) = read_der_tlv(signature, &mut cursor, 0x02) else {
        return false;
    };
    cursor == sequence_end
        && (1..=33).contains(&r.len())
        && (1..=33).contains(&s.len())
        && strict_positive_integer(r)
        && strict_positive_integer(s)
}

fn read_der_tlv<'a>(input: &'a [u8], cursor: &mut usize, tag: u8) -> Option<&'a [u8]> {
    if *input.get(*cursor)? != tag {
        return None;
    }
    *cursor += 1;
    let length = read_short_der_length(input, cursor)?;
    let end = cursor.checked_add(length)?;
    let value = input.get(*cursor..end)?;
    *cursor = end;
    Some(value)
}

fn read_short_der_length(input: &[u8], cursor: &mut usize) -> Option<usize> {
    let length = *input.get(*cursor)?;
    *cursor += 1;
    if length & 0x80 == 0 {
        Some(length as usize)
    } else {
        None
    }
}

fn strict_positive_integer(value: &[u8]) -> bool {
    !value.is_empty()
        && value[0] & 0x80 == 0
        && !(value[0] == 0 && (value.len() == 1 || value[1] & 0x80 == 0))
        && value.iter().any(|byte| *byte != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_envelope_round_trips_without_pem() {
        let provider_reference = [0x41, 0x00, 0x7f, 0xff];
        let mut public_key = [0u8; PUBLIC_KEY_BYTES];
        public_key[0] = 0x04;

        let encoded = encode_reference(REFERENCE_PLATFORM_LINUX, &provider_reference, &public_key)
            .expect("reference");
        assert!(HardwareKey::is_reference(&encoded));
        assert!(!encoded.starts_with(b"-----BEGIN"));

        let parsed = parse_reference(&encoded).expect("parse");
        assert_eq!(parsed.platform, REFERENCE_PLATFORM_LINUX);
        assert_eq!(parsed.provider_reference.as_slice(), provider_reference);
        assert_eq!(parsed.public_key, public_key);
    }

    #[test]
    fn reference_envelope_rejects_truncation_and_unknown_fields() {
        let mut public_key = [0u8; PUBLIC_KEY_BYTES];
        public_key[0] = 0x04;
        let encoded = encode_reference(REFERENCE_PLATFORM_LINUX, b"provider", &public_key)
            .expect("reference");

        for length in 0..encoded.len() {
            assert!(!HardwareKey::is_reference(&encoded[..length]));
        }

        let mut wrong_version = encoded.clone();
        wrong_version[REFERENCE_MAGIC.len()] = REFERENCE_VERSION + 1;
        assert!(!HardwareKey::is_reference(&wrong_version));

        let mut wrong_platform = encoded.clone();
        wrong_platform[REFERENCE_MAGIC.len() + 1] = 0xff;
        assert!(!HardwareKey::is_reference(&wrong_platform));

        let mut wrong_length = encoded;
        let length_offset = REFERENCE_MAGIC.len() + 1 + 1;
        wrong_length[length_offset..length_offset + 2].copy_from_slice(&0x7fffu16.to_be_bytes());
        assert!(!HardwareKey::is_reference(&wrong_length));
    }

    #[test]
    fn p1363_conversion_is_canonical_and_rejects_zero_components() {
        let mut p1363 = [0u8; P1363_SIGNATURE_BYTES];
        p1363[0] = 0x80;
        p1363[31] = 0x01;
        p1363[63] = 0x02;
        let der = p1363_to_der(&p1363).expect("DER");
        let mut expected = vec![0x30, 0x26, 0x02, 0x21, 0x00, 0x80];
        expected.extend([0u8; 30]);
        expected.extend([0x01, 0x02, 0x01, 0x02]);
        assert_eq!(der, expected);
        assert!(is_strict_ecdsa_der(&der));

        let mut zero = [0u8; P1363_SIGNATURE_BYTES];
        zero[63] = 1;
        assert_eq!(p1363_to_der(&zero), Err(Error::OperationFailed));
    }

    #[test]
    fn der_validation_rejects_noncanonical_or_trailing_bytes() {
        assert!(is_strict_ecdsa_der(&[
            0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01
        ]));
        assert!(!is_strict_ecdsa_der(&[
            0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01
        ]));
        assert!(!is_strict_ecdsa_der(&[
            0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00
        ]));
        assert!(!is_strict_ecdsa_der(&[
            0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01
        ]));
    }

    #[test]
    fn spki_and_traits_are_p256_only() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<HardwareKey>();

        let mut public_key = [0u8; PUBLIC_KEY_BYTES];
        public_key[0] = 0x04;
        let spki =
            rustls::sign::public_key_to_spki(&rustls::pki_types::alg_id::ECDSA_P256, public_key);
        assert_eq!(spki.as_ref().first(), Some(&0x30));
        assert_eq!(spki.as_ref().len(), 91);
    }

    #[test]
    #[ignore = "requires a physical platform hardware key"]
    fn real_provider_round_trip() {
        let (key, reference) = HardwareKey::create().expect("hardware key");
        let reopened = HardwareKey::open(&reference).expect("reopen hardware key");
        assert_eq!(key.provider(), reopened.provider());
        drop(reopened);
        key.delete().expect("delete or release hardware key");
    }
}
