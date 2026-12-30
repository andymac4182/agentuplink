//! TLS configuration and identity extraction.

mod role;

pub use role::{CertificateRole, SanName};
use role::{DEVICE_ROLE_PREFIX, PEER_ROLE_PREFIX};

use std::{fmt, io::Cursor, sync::Arc};

use rustls::{
    ClientConfig, RootCertStore, ServerConfig, SignatureScheme,
    crypto::{self, CryptoProvider, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, PrivateKeyDer, UnixTime},
    server::{NoServerSessionStorage, WebPkiClientVerifier, danger::ClientCertVerifier},
    sign::{CertifiedKey, SigningKey, SingleCertAndKey},
    version,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x509_parser::{extensions::GeneralName, parse_x509_certificate};

const TLS13: &[&rustls::SupportedProtocolVersion] = &[&version::TLS13];
const ML_DSA_65_OID: &str = "2.16.840.1.101.3.4.3.18";

/// A SHA-256 digest of a certificate's DER-encoded SubjectPublicKeyInfo.
///
/// This is a public-key pin, rather than a certificate fingerprint.  It
/// remains stable across certificate renewal when the key is deliberately
/// reused, and it is suitable for the separately managed relay peer pin set.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SpkiSha256([u8; 32]);

impl SpkiSha256 {
    /// Construct a pin from its raw digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Return the raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Return the lower-case hexadecimal representation used by diagnostics.
    #[must_use]
    pub fn to_hex(self) -> String {
        encode_hex(&self.0)
    }
}

impl fmt::Display for SpkiSha256 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&encode_hex(&self.0))
    }
}

/// Certificate metadata inserted into an Axum request after a successful
/// rustls client-authenticated handshake.
///
/// There is intentionally no public constructor.  Consumers obtain this
/// value from `serve`'s request extension, and the transport
/// crate creates it only from the peer certificate chain returned by rustls.
///
/// A clone is cheap: a relay hands one to every request of a connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsIdentity(Arc<Observed>);

#[derive(Debug, Eq, PartialEq)]
struct Observed {
    role: CertificateRole,
    spki_sha256: SpkiSha256,
    certificate_serial: String,
    certificate_not_before: i64,
    certificate_expires_at: i64,
    subject: String,
    subject_alt_names: Vec<SanName>,
}

impl TlsIdentity {
    /// Return the role parsed from the URI SAN.
    #[must_use]
    pub fn role(&self) -> &CertificateRole {
        &self.0.role
    }

    /// Return the SPKI SHA-256 public-key pin.
    #[must_use]
    pub fn spki_sha256(&self) -> SpkiSha256 {
        self.0.spki_sha256
    }

    /// Return the leaf certificate serial as lower-case, colon-separated
    /// hexadecimal bytes in the same representation used by x509-parser.
    ///
    /// This is observed certificate metadata.  It is not an authorization
    /// decision and must still be compared with the authoritative credential
    /// record by the caller.
    #[must_use]
    pub fn certificate_serial(&self) -> &str {
        &self.0.certificate_serial
    }

    /// Return the leaf certificate's `notBefore` value as Unix seconds.
    ///
    /// This is observed certificate metadata.  It is not an authorization
    /// decision and must still be checked against the authoritative
    /// credential validity window by the caller.
    #[must_use]
    pub fn certificate_not_before(&self) -> i64 {
        self.0.certificate_not_before
    }

    /// Return the leaf certificate's `notAfter` value as Unix seconds.
    #[must_use]
    pub fn certificate_expires_at(&self) -> i64 {
        self.0.certificate_expires_at
    }

    /// Return the RFC 4514-like subject rendering supplied by x509-parser.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.0.subject
    }

    /// Return the parsed SAN values.
    #[must_use]
    pub fn subject_alt_names(&self) -> &[SanName] {
        &self.0.subject_alt_names
    }

    /// Return the role identifier from the authoritative SAN marker.
    #[must_use]
    pub fn role_id(&self) -> &str {
        self.0.role.id()
    }
}

/// Errors while parsing metadata from a certificate chain that rustls has
/// already verified.
#[derive(Debug, Error)]
pub enum TlsIdentityError {
    /// No leaf certificate was supplied.
    #[error("TLS peer did not present a leaf certificate")]
    MissingLeaf,
    /// The leaf DER was malformed.
    #[error("invalid leaf certificate DER: {0}")]
    Certificate(String),
    /// A certificate chain had no role marker or had conflicting markers.
    #[error(
        "leaf certificate must contain exactly one {DEVICE_ROLE_PREFIX}<id> or {PEER_ROLE_PREFIX}<id> URI SAN"
    )]
    InvalidRole,
    /// A role marker was empty.
    #[error("leaf certificate role URI has an empty identifier")]
    EmptyRoleId,
}

/// Errors raised while constructing a rustls configuration from PEM input.
#[derive(Debug, Error)]
pub enum TlsConfigError {
    /// PEM input could not be read.
    #[error("invalid PEM input: {0}")]
    Pem(#[source] std::io::Error),
    /// A certificate chain was empty.
    #[error("{0} PEM did not contain a certificate")]
    MissingCertificate(&'static str),
    /// A private key was absent.
    #[error("private-key PEM did not contain a supported private key")]
    MissingPrivateKey,
    /// A CA bundle was empty.
    #[error("client/server CA PEM did not contain a certificate")]
    MissingCertificateAuthority,
    /// A CA certificate could not be inserted into the trust store.
    #[error("invalid certificate authority: {0}")]
    InvalidCertificateAuthority(String),
    /// A certificate did not satisfy the direct-deployment certificate policy.
    #[error("certificate policy violation: {0}")]
    CertificatePolicy(&'static str),
    /// A certificate could not be parsed while checking its direct-deployment
    /// policy.
    #[error("invalid certificate: {0}")]
    InvalidCertificate(String),
    /// Rustls rejected a certificate, key, verifier, or protocol configuration.
    #[error("rustls configuration error: {0}")]
    Rustls(#[source] rustls::Error),
    /// Rustls could not construct a certificate verifier.
    #[error("certificate verifier configuration error: {0}")]
    Verifier(String),
    /// A QUIC wrapper could not be constructed from the rustls configuration.
    #[error("QUIC TLS configuration error: {0}")]
    Quic(String),
}

/// Compatibility alias for callers that want to name client configuration
/// errors explicitly while retaining one error type.
pub type ClientTlsConfigError = TlsConfigError;

/// Parse a leaf certificate and derive its authenticated metadata.
///
/// This function only parses DER.  It does not verify the chain, validity,
/// key usage, or revocation.  Call it only with the certificate chain exposed
/// by a completed rustls handshake, or after an equivalent verifier has run.
pub fn parse_leaf_identity(chain: &[CertificateDer<'_>]) -> Result<TlsIdentity, TlsIdentityError> {
    let leaf = chain.first().ok_or(TlsIdentityError::MissingLeaf)?;
    let (_, certificate) = parse_x509_certificate(leaf.as_ref())
        .map_err(|error| TlsIdentityError::Certificate(error.to_string()))?;

    let subject = certificate.subject().to_string();
    let subject_alt_names = certificate
        .subject_alternative_name()
        .map_err(|error| TlsIdentityError::Certificate(error.to_string()))?
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .map(san_name)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let role = role_from_sans(&subject_alt_names)?;
    let spki_sha256 = spki_sha256_from_der(leaf.as_ref())?;

    Ok(TlsIdentity(Arc::new(Observed {
        role,
        spki_sha256,
        certificate_serial: certificate.raw_serial_as_string(),
        certificate_not_before: certificate.validity().not_before.timestamp(),
        certificate_expires_at: certificate.validity().not_after.timestamp(),
        subject,
        subject_alt_names,
    })))
}

/// Derive the metadata view of one DER leaf certificate with the same parser
/// the device and peer listeners apply after a completed handshake: the role
/// URI SAN, the SPKI SHA-256 pin, the serial and the validity window.
///
/// Like `parse_leaf_identity` this only parses; it verifies no chain,
/// signature, validity or revocation.  It exists so an operator provisioning
/// path can record a device credential from the certificate the listener will
/// later see, instead of deriving any of those facts a second way (task row
/// M6-C21).
pub fn leaf_identity_from_der(der: &[u8]) -> Result<TlsIdentity, TlsIdentityError> {
    parse_leaf_identity(&[CertificateDer::from(der)])
}

/// Largest certificate chain a key proof may carry: the leaf and at most
/// three intermediates.
pub const MAX_KEY_PROOF_CHAIN: usize = 4;
/// Largest total DER size of a key-proof certificate chain.
///
/// ML-DSA certificates are larger than their classical counterparts, so the
/// bound is expressed in bytes as well as certificate count.  It matches the
/// device-proof wire decoder's limit and is checked before certificate
/// verification or identity parsing allocates any per-certificate state.
pub const MAX_KEY_PROOF_CHAIN_BYTES: usize = 16 * 1024;

/// The signature schemes a key proof may use, in the order a signer prefers
/// them.  They are the TLS 1.3 certificate schemes, so a device key that can
/// authenticate an mTLS handshake can also sign a proof.
const KEY_PROOF_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ML_DSA_65,
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
];

/// Why a key proof was refused.
#[derive(Debug, Error)]
pub enum KeyProofError {
    /// The proof carried no certificate.
    #[error("key proof carried no certificate")]
    EmptyChain,
    /// The proof carried more than [`MAX_KEY_PROOF_CHAIN`] certificates.
    #[error("key proof certificate chain is too long")]
    ChainTooLong,
    /// The proof's certificate chain exceeded [`MAX_KEY_PROOF_CHAIN_BYTES`].
    #[error("key proof certificate chain is too large")]
    ChainTooLarge,
    /// The chain did not verify against the device certificate authority
    /// (untrusted issuer, wrong usage, and every failure other than
    /// [`Self::NotCurrent`]).
    #[error("key proof certificate chain was refused: {0}")]
    Chain(String),
    /// The chain is expired or not yet valid at the supplied time.  These
    /// are exactly the verifier results for which the mTLS listener's
    /// handshake sends the TLS `certificate_expired` alert, so a caller that
    /// reports this separately tells the device no more than that alert.
    #[error("key proof certificate chain is expired or not yet valid")]
    NotCurrent,
    /// The leaf certificate's role metadata could not be read.
    #[error(transparent)]
    Identity(#[from] TlsIdentityError),
    /// The leaf certificate is not a device certificate.
    #[error("key proof certificate is not a device certificate")]
    NotDevice,
    /// The signature scheme is not one a key proof may use.
    #[error("key proof signature scheme is not supported")]
    UnsupportedScheme,
    /// The signature does not verify over the transcript under the leaf key.
    #[error("key proof signature does not verify")]
    Signature,
    /// The supplied verification time precedes the Unix epoch.
    #[error("key proof verification time is before the Unix epoch")]
    Time,
    /// The private key could not be loaded or could not sign.
    #[error("key proof signing failed: {0}")]
    Signing(String),
}

/// Verifies "key proof in protocol": a device certificate chain plus a
/// signature over a transcript, presented inside an already-open stream
/// instead of in the TLS handshake.
///
/// It applies the checks the mTLS device listener applies in its handshake,
/// with the same rustls verifier: the chain must reach the configured device
/// certificate authority, be inside its validity and be usable for client
/// authentication, and the signature must verify under the leaf key.  It then
/// requires the device role.  The result is the same [`TlsIdentity`] the
/// listener produces, so the caller's catalog checks are unchanged.
///
/// The verifier does not build or interpret the transcript.  The caller must
/// sign and verify bytes that bind a single-use nonce and the context the
/// proof is for; replay protection lives there.
pub struct KeyProofVerifier {
    verifier: Arc<dyn ClientCertVerifier>,
    roots: Arc<RootCertStore>,
    algorithms: WebPkiSupportedAlgorithms,
    require_ml_dsa_65: bool,
}

impl fmt::Debug for KeyProofVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyProofVerifier")
            .finish_non_exhaustive()
    }
}

impl KeyProofVerifier {
    /// Build a verifier that trusts the certificate authorities in `ca_pem`,
    /// the same bundle an mTLS device listener is given.
    pub fn from_client_ca_pem(ca_pem: &[u8]) -> Result<Self, TlsConfigError> {
        Self::with_roots(require_root_certificates(ca_pem)?, false)
    }

    /// Build a verifier for the direct-device key-proof path.
    ///
    /// Direct deployments use ML-DSA-65 certificate keys and signatures for
    /// both the configured device CA and every presented certificate in the
    /// proof chain.  The returned verifier still delegates path, validity,
    /// usage and signature verification to rustls/webpki.
    pub fn from_ml_dsa_65_client_ca_pem(ca_pem: &[u8]) -> Result<Self, TlsConfigError> {
        Self::with_roots(require_ml_dsa_65_root_certificates(ca_pem)?, true)
    }

    fn with_roots(roots: RootCertStore, require_ml_dsa_65: bool) -> Result<Self, TlsConfigError> {
        let roots = Arc::new(roots);
        let provider = aws_lc_rs_provider();
        let algorithms = provider.signature_verification_algorithms;
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::clone(&roots), provider)
            .build()
            .map_err(|error| TlsConfigError::Verifier(error.to_string()))?;
        Ok(Self {
            verifier,
            roots,
            algorithms,
            require_ml_dsa_65,
        })
    }

    fn validate_presented_chain(
        &self,
        chain: &[CertificateDer<'_>],
        now: std::time::SystemTime,
    ) -> Result<UnixTime, KeyProofError> {
        validate_certificate_chain_der(chain)?;
        if self.require_ml_dsa_65 {
            validate_ml_dsa_65_certificate_chain(chain)
                .map_err(|error| KeyProofError::Chain(error.to_string()))?;
        }
        now.duration_since(std::time::UNIX_EPOCH)
            .map(UnixTime::since_unix_epoch)
            .map_err(|_| KeyProofError::Time)
    }

    fn verify_chain<'a, 'der>(
        &self,
        chain: &'a [CertificateDer<'der>],
        now: std::time::SystemTime,
    ) -> Result<&'a CertificateDer<'der>, KeyProofError> {
        let now = self.validate_presented_chain(chain, now)?;
        let (leaf, intermediates) = chain.split_first().ok_or(KeyProofError::EmptyChain)?;
        self.verifier
            .verify_client_cert(leaf, intermediates, now)
            .map_err(|error| match error {
                // The set rustls maps to the `certificate_expired` alert.
                rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Expired
                    | rustls::CertificateError::ExpiredContext { .. }
                    | rustls::CertificateError::NotValidYet
                    | rustls::CertificateError::NotValidYetContext { .. },
                ) => KeyProofError::NotCurrent,
                error => KeyProofError::Chain(error.to_string()),
            })?;
        Ok(leaf)
    }

    /// Verify a device certificate chain and return its parsed identity.
    ///
    /// This applies the same issuer, validity and client-authentication checks
    /// as the device mTLS listener, then requires the device URI role marker.
    /// It does **not** prove possession of the leaf private key; callers using
    /// an HTTP header transport must obtain that proof from their trusted
    /// transport boundary separately.
    pub fn verify_device_certificate_chain(
        &self,
        chain: &[CertificateDer<'_>],
        now: std::time::SystemTime,
    ) -> Result<TlsIdentity, KeyProofError> {
        self.verify_chain(chain, now)?;
        device_identity(chain)
    }

    /// Validate an ordered viewer chain from a mutually authenticated proxy.
    ///
    /// TLS path builders may ignore or reorder extra certificates. On this
    /// HTTP boundary every intermediate must belong to the verified path,
    /// in leaf-to-root order. Accept an optional final trust anchor only if
    /// it equals the one selected from the configured device roots.
    pub fn verify_forwarded_device_chain(
        &self,
        chain: &[CertificateDer<'_>],
        now: std::time::SystemTime,
    ) -> Result<TlsIdentity, KeyProofError> {
        let now = self.validate_presented_chain(chain, now)?;
        let (leaf, rest) = chain.split_first().ok_or(KeyProofError::EmptyChain)?;
        let certificate = webpki::EndEntityCert::try_from(leaf)
            .map_err(|error| KeyProofError::Chain(error.to_string()))?;
        let path = certificate
            .verify_for_usage(
                self.algorithms.all,
                &self.roots.roots,
                rest,
                now,
                webpki::KeyUsage::client_auth(),
                None,
                None,
            )
            .map_err(|error| KeyProofError::Chain(error.to_string()))?;
        let mut presented = rest.iter();
        for intermediate in path.intermediate_certificates() {
            if presented.next() != Some(&intermediate.der()) {
                return Err(KeyProofError::Chain("out-of-order viewer chain".into()));
            }
        }
        if let Some(last) = presented.next()
            && (presented.next().is_some()
                || webpki::anchor_from_trusted_cert(last).as_ref().ok() != Some(path.anchor()))
        {
            return Err(KeyProofError::Chain(
                "unrelated viewer chain certificate".into(),
            ));
        }
        device_identity(chain)
    }

    /// Verify a device's key proof and return its identity.
    ///
    /// `chain` is leaf first.  `scheme` is the TLS `SignatureScheme` code
    /// point the device signed with, and `signature` its signature over
    /// exactly `transcript`.  `now` is the time the chain's validity is
    /// judged at.
    pub fn verify_device(
        &self,
        chain: &[CertificateDer<'_>],
        scheme: u16,
        signature: &[u8],
        transcript: &[u8],
        now: std::time::SystemTime,
    ) -> Result<TlsIdentity, KeyProofError> {
        let leaf = self.verify_chain(chain, now)?;
        let scheme = SignatureScheme::from(scheme);
        if self.require_ml_dsa_65 && scheme != SignatureScheme::ML_DSA_65 {
            return Err(KeyProofError::UnsupportedScheme);
        }
        if !KEY_PROOF_SCHEMES.contains(&scheme) {
            return Err(KeyProofError::UnsupportedScheme);
        }
        let algorithm = self
            .algorithms
            .mapping
            .iter()
            .find(|(candidate, _)| *candidate == scheme)
            .and_then(|(_, algorithms)| algorithms.first())
            .ok_or(KeyProofError::UnsupportedScheme)?;
        let certificate = webpki::EndEntityCert::try_from(leaf)
            .map_err(|error| KeyProofError::Chain(error.to_string()))?;
        certificate
            .verify_signature(*algorithm, transcript, signature)
            .map_err(|_| KeyProofError::Signature)?;
        device_identity(chain)
    }
}

fn validate_certificate_chain_der(chain: &[CertificateDer<'_>]) -> Result<(), KeyProofError> {
    if chain.is_empty() {
        return Err(KeyProofError::EmptyChain);
    }
    if chain.len() > MAX_KEY_PROOF_CHAIN {
        return Err(KeyProofError::ChainTooLong);
    }
    let mut total = 0_usize;
    for certificate in chain {
        if certificate.is_empty() {
            return Err(KeyProofError::Chain("certificate DER is empty".into()));
        }
        total = total
            .checked_add(certificate.len())
            .ok_or(KeyProofError::ChainTooLarge)?;
        if total > MAX_KEY_PROOF_CHAIN_BYTES {
            return Err(KeyProofError::ChainTooLarge);
        }
        let (remainder, _) = parse_x509_certificate(certificate.as_ref())
            .map_err(|error| KeyProofError::Chain(error.to_string()))?;
        if !remainder.is_empty() {
            return Err(KeyProofError::Chain(
                "certificate DER contains trailing data".into(),
            ));
        }
    }
    Ok(())
}

/// Check the direct-deployment certificate policy for a parsed chain.
///
/// Every certificate must use ML-DSA-65 for both its SubjectPublicKeyInfo and
/// the signature on the certificate.  This is deliberately an algorithm
/// policy check only: path building, validity, key usage and cryptographic
/// signature verification remain rustls/webpki's responsibility.
pub fn validate_ml_dsa_65_certificate_chain(
    chain: &[CertificateDer<'_>],
) -> Result<(), TlsConfigError> {
    if chain.is_empty() {
        return Err(TlsConfigError::MissingCertificate(
            "direct certificate chain",
        ));
    }
    for certificate in chain {
        let (_, certificate) = parse_x509_certificate(certificate.as_ref())
            .map_err(|error| TlsConfigError::InvalidCertificate(error.to_string()))?;
        let public_key_algorithm = certificate.public_key().algorithm.algorithm.to_id_string();
        let signature_algorithm = certificate.signature_algorithm.algorithm.to_id_string();
        if public_key_algorithm != ML_DSA_65_OID || signature_algorithm != ML_DSA_65_OID {
            return Err(TlsConfigError::CertificatePolicy(
                "direct TLS credentials require ML-DSA-65 public keys and signatures",
            ));
        }
    }
    Ok(())
}

fn device_identity(chain: &[CertificateDer<'_>]) -> Result<TlsIdentity, KeyProofError> {
    let identity = parse_leaf_identity(chain)?;
    if !identity.role().is_device() {
        return Err(KeyProofError::NotDevice);
    }
    Ok(identity)
}

/// Preflight an externally issued device chain for credential registration.
/// This checks the issuer, validity, client usage and role. The operator must
/// still authorise the device and match its expected ID. Socket admission
/// always requires a separate proof of possession of the corresponding key.
pub fn verify_device_certificate_chain_pem(
    mut chain_pem: &[u8],
    ca_pem: &[u8],
) -> Result<TlsIdentity, KeyProofError> {
    let chain = crate::pem::certs(&mut chain_pem)
        .take(MAX_KEY_PROOF_CHAIN + 1)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| KeyProofError::Chain("invalid device certificate PEM".into()))?;
    validate_certificate_chain_der(&chain)?;
    let verifier = KeyProofVerifier::from_client_ca_pem(ca_pem)
        .map_err(|_| KeyProofError::Chain("invalid device CA bundle".into()))?;
    verifier.verify_device_certificate_chain(&chain, std::time::SystemTime::now())
}

/// Preflight a direct-device certificate chain under the ML-DSA-65 policy.
///
/// This is the strict counterpart to
/// [`verify_device_certificate_chain_pem`].  It performs the same rustls
/// chain, validity and client-usage checks, while refusing classical public
/// keys or certificate signatures before admission.
pub fn verify_ml_dsa_65_device_certificate_chain_pem(
    mut chain_pem: &[u8],
    ca_pem: &[u8],
) -> Result<TlsIdentity, KeyProofError> {
    let chain = crate::pem::certs(&mut chain_pem)
        .take(MAX_KEY_PROOF_CHAIN + 1)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| KeyProofError::Chain("invalid device certificate PEM".into()))?;
    validate_certificate_chain_der(&chain)?;
    validate_ml_dsa_65_certificate_chain(&chain)
        .map_err(|error| KeyProofError::Chain(error.to_string()))?;
    let verifier = KeyProofVerifier::from_ml_dsa_65_client_ca_pem(ca_pem)
        .map_err(|_| KeyProofError::Chain("invalid device CA bundle".into()))?;
    verifier.verify_device_certificate_chain(&chain, std::time::SystemTime::now())
}

/// A device private key loaded once for signing key proofs.
///
/// A connector answers a challenge on its control socket and on every data
/// socket, for as long as it runs.  Holding the loaded key means the PEM is
/// parsed and the DER copied once, not once per proof.  `Debug` shows
/// nothing of the key.
#[derive(Clone)]
pub struct KeyProofSigner {
    key: Arc<dyn rustls::sign::SigningKey>,
}

impl fmt::Debug for KeyProofSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("KeyProofSigner(<redacted>)")
    }
}

impl KeyProofSigner {
    /// Load `key`.  It is only borrowed, so the caller decides what happens
    /// to the DER afterwards (wiping it, for one).
    pub fn new(key: &PrivateKeyDer<'_>) -> Result<Self, KeyProofError> {
        // What the AWS-LC provider's `load_private_key` does, without taking
        // ownership of the DER. This includes ML-DSA PKCS#8 keys.
        let key = crypto::aws_lc_rs::sign::any_supported_type(key)
            .map_err(|error| KeyProofError::Signing(error.to_string()))?;
        Self::from_signing_key(key)
    }

    /// Load an ML-DSA-65 key for a direct-device proof.
    ///
    /// The generic [`Self::new`] constructor is retained for the explicit
    /// CloudFront/protocol compatibility path.  Direct deployments must use
    /// this constructor so a classical key cannot be selected accidentally.
    pub fn new_ml_dsa_65(key: &PrivateKeyDer<'_>) -> Result<Self, KeyProofError> {
        let signer = Self::new(key)?;
        signer.require_ml_dsa_65()?;
        Ok(signer)
    }

    /// Wrap an already-loaded signing key for key proofs.
    ///
    /// The key must expose its RFC 5280 SubjectPublicKeyInfo. Refusing a key
    /// whose public half is unavailable keeps callers from creating a proof
    /// signer whose certificate relationship cannot be checked by the TLS
    /// configuration adapter.
    pub fn from_signing_key(key: Arc<dyn SigningKey>) -> Result<Self, KeyProofError> {
        if key.public_key().is_none() {
            return Err(KeyProofError::Signing(
                "signing key does not expose a public key".into(),
            ));
        }
        Ok(Self { key })
    }

    /// Wrap an already-loaded ML-DSA-65 signing key for direct-device proofs.
    pub fn from_signing_key_ml_dsa_65(key: Arc<dyn SigningKey>) -> Result<Self, KeyProofError> {
        let signer = Self::from_signing_key(key)?;
        signer.require_ml_dsa_65()?;
        Ok(signer)
    }

    fn require_ml_dsa_65(&self) -> Result<(), KeyProofError> {
        if self
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_65])
            .is_none()
        {
            return Err(KeyProofError::UnsupportedScheme);
        }
        Ok(())
    }

    /// Sign a key-proof transcript.
    ///
    /// Returns the TLS `SignatureScheme` code point chosen for the key and
    /// the signature over exactly `transcript`, in the form
    /// [`KeyProofVerifier::verify_device`] accepts.
    pub fn sign(&self, transcript: &[u8]) -> Result<(u16, Vec<u8>), KeyProofError> {
        let signer = self
            .key
            .choose_scheme(KEY_PROOF_SCHEMES)
            .ok_or(KeyProofError::UnsupportedScheme)?;
        let signature = signer
            .sign(transcript)
            .map_err(|error| KeyProofError::Signing(error.to_string()))?;
        Ok((u16::from(signer.scheme()), signature))
    }
}

/// Sign one key-proof transcript with a device private key: a
/// [`KeyProofSigner`] used once.
pub fn sign_key_proof(
    key: PrivateKeyDer<'static>,
    transcript: &[u8],
) -> Result<(u16, Vec<u8>), KeyProofError> {
    KeyProofSigner::new(&key)?.sign(transcript)
}

/// Derive an SPKI SHA-256 pin from a DER-encoded leaf certificate.
pub fn spki_sha256_from_der(der: &[u8]) -> Result<SpkiSha256, TlsIdentityError> {
    leaf_pin_and_validity(der).map(|(pin, _, _)| pin)
}

/// Extract the public key pin, notBefore and notAfter Unix seconds of a
/// generic TLS leaf, without requiring a device or relay URI SAN. This only
/// parses metadata. An authenticated peer requires a verified TLS handshake.
pub fn leaf_pin_and_validity(der: &[u8]) -> Result<(SpkiSha256, i64, i64), TlsIdentityError> {
    let (_, certificate) = parse_x509_certificate(der)
        .map_err(|error| TlsIdentityError::Certificate(error.to_string()))?;
    let mut digest = Sha256::new();
    digest.update(certificate.public_key().raw);
    let bytes: [u8; 32] = digest.finalize().into();
    Ok((
        SpkiSha256(bytes),
        certificate.validity().not_before.timestamp(),
        certificate.validity().not_after.timestamp(),
    ))
}

fn role_from_sans(sans: &[SanName]) -> Result<CertificateRole, TlsIdentityError> {
    role::extract(sans).map_err(|error| match error {
        role::InvalidRole::Empty => TlsIdentityError::EmptyRoleId,
        role::InvalidRole::MissingOrMultiple => TlsIdentityError::InvalidRole,
    })
}

fn san_name(name: &GeneralName<'_>) -> SanName {
    match name {
        GeneralName::DNSName(value) => SanName::Dns((*value).to_owned()),
        GeneralName::URI(value) => SanName::Uri((*value).to_owned()),
        GeneralName::RFC822Name(value) => SanName::Rfc822((*value).to_owned()),
        GeneralName::IPAddress(value) => SanName::Ip(encode_hex(value)),
        GeneralName::DirectoryName(value) => SanName::Directory(value.to_string()),
        other => SanName::Other(other.to_string()),
    }
}

/// Parse a mandatory trust bundle for client or server authentication.
pub fn require_root_certificates(pem: &[u8]) -> Result<RootCertStore, TlsConfigError> {
    let certificates = parse_certificates(pem, "CA")?;
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots
            .add(certificate)
            .map_err(|error| TlsConfigError::InvalidCertificateAuthority(error.to_string()))?;
    }
    if roots.is_empty() {
        return Err(TlsConfigError::MissingCertificateAuthority);
    }
    Ok(roots)
}

/// Parse a direct-deployment trust bundle and require ML-DSA-65 roots.
///
/// The generic [`require_root_certificates`] helper remains available for
/// CloudFront mTLS, public consumer TLS and externally provisioned services.
/// Direct device and private-peer listeners must use this stricter helper.
pub fn require_ml_dsa_65_root_certificates(pem: &[u8]) -> Result<RootCertStore, TlsConfigError> {
    let certificates = parse_certificates(pem, "ML-DSA-65 CA")?;
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        validate_ml_dsa_65_certificate_chain(std::slice::from_ref(&certificate))?;
        roots
            .add(certificate)
            .map_err(|error| TlsConfigError::InvalidCertificateAuthority(error.to_string()))?;
    }
    if roots.is_empty() {
        return Err(TlsConfigError::MissingCertificateAuthority);
    }
    Ok(roots)
}

/// Build a mandatory client certificate verifier from a dedicated CA bundle.
///
/// The verifier rejects anonymous clients; it is suitable for both device and
/// relay-peer listeners.  Role separation remains a separate SAN/catalogue
/// policy check after the handshake.
pub fn require_client_ca(
    ca_pem: &[u8],
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, TlsConfigError> {
    let provider = aws_lc_rs_provider();
    require_client_ca_with_provider(ca_pem, provider)
}

/// Build a consumer HTTPS server configuration.  Supplying `Some(ca_pem)`
/// switches the listener to mandatory mTLS, which is required for device and
/// peer listeners; `None` leaves consumer authentication to the HTTP layer.
pub fn load_server_config_from_pem(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    client_ca_pem: Option<&[u8]>,
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    load_server_config_from_pem_with_alpn(
        certificate_pem,
        private_key_pem,
        client_ca_pem,
        &[b"h2", b"http/1.1"],
    )
}

/// Build the public consumer listener's TLS configuration (task row
/// M6-C194, option (e)).
///
/// The same as [`load_server_config_from_pem`], plus **TLS 1.3 stateless
/// session tickets** when the listener does not require client certificates
/// (`client_ca_pem` is `None`).  A client that resumes skips the server's
/// certificate signature, which is most of a full handshake's server CPU, so
/// the reconnects that connection turnover (M6-C193) and `CONNECTION_LIMIT`
/// refusals cause are cheaper.  The ticket key is generated in memory by
/// rustls's `Ticketer`, which rotates it every six hours; it is never
/// written, logged or shared between relays (a resumption on another relay
/// falls back to a full handshake).  Early data (0-RTT) stays off, so a
/// resumed connection cannot replay a request.  With a client CA the listener
/// is an mTLS listener and resumption stays disabled, as on the device and
/// peer listeners: every mTLS connection presents fresh certificate evidence.
pub fn load_consumer_server_config_from_pem(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    client_ca_pem: Option<&[u8]>,
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    let config = load_server_config_from_pem(certificate_pem, private_key_pem, client_ca_pem)?;
    if client_ca_pem.is_some() {
        return Ok(config);
    }
    let mut config = Arc::unwrap_or_clone(config);
    config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().map_err(TlsConfigError::Rustls)?;
    config.send_tls13_tickets = CONSUMER_TLS13_TICKETS;
    // 0-RTT stays off: a resumed connection must not replay a request.
    config.max_early_data_size = 0;
    config.send_half_rtt_data = false;
    Ok(Arc::new(config))
}

/// Tickets sent after each full consumer handshake: one per reconnect a
/// client may make before its next full handshake refreshes them.
const CONSUMER_TLS13_TICKETS: usize = 2;

/// Build a TLS 1.3 server configuration with explicit ALPN and optional
/// mandatory client authentication.
pub fn load_server_config_from_pem_with_alpn(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    client_ca_pem: Option<&[u8]>,
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    let certificate_chain = parse_certificates(certificate_pem, "server certificate")?;
    let private_key = parse_private_key(private_key_pem)?;
    let provider = aws_lc_rs_provider();
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(TLS13)
        .map_err(TlsConfigError::Rustls)?;
    let mut config = match client_ca_pem {
        Some(ca_pem) => builder
            .with_client_cert_verifier(require_client_ca_with_provider(ca_pem, provider)?)
            .with_single_cert(certificate_chain, private_key)
            .map_err(TlsConfigError::Rustls)?,
        None => builder
            .with_no_client_auth()
            .with_single_cert(certificate_chain, private_key)
            .map_err(TlsConfigError::Rustls)?,
    };
    config.alpn_protocols = alpn_protocols
        .iter()
        .map(|protocol| protocol.to_vec())
        .collect();
    disable_server_resumption(&mut config);
    Ok(Arc::new(config))
}

/// Build the direct device mTLS server configuration.
///
/// This path is intentionally strict: the local server chain and client CA
/// must use ML-DSA-65, and TLS 1.3 is limited to X25519MLKEM768.  Use
/// [`load_server_config_from_pem`] for the explicit CloudFront/public TLS
/// compatibility paths.
pub fn load_direct_device_server_config_from_pem(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    load_direct_device_server_config_from_pem_with_alpn(
        certificate_pem,
        private_key_pem,
        client_ca_pem,
        &[b"h2", b"http/1.1"],
    )
}

/// Build a strict direct device mTLS server configuration with explicit ALPN.
/// Check the entire configured chain, then omit self-signed roots on the wire.
pub fn load_direct_device_server_config_from_pem_with_alpn(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    client_ca_pem: &[u8],
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    let certificate_chain =
        parse_certificates(certificate_pem, "direct device server certificate")?;
    validate_ml_dsa_65_certificate_chain(&certificate_chain)?;
    let private_key = parse_private_key(private_key_pem)?;
    let provider = hybrid_only_provider();
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(TLS13)
        .map_err(TlsConfigError::Rustls)?;
    let mut config = builder
        .with_client_cert_verifier(require_ml_dsa_65_client_ca_with_provider(
            client_ca_pem,
            provider,
        )?)
        .with_single_cert(without_own_roots(certificate_chain), private_key)
        .map_err(TlsConfigError::Rustls)?;
    config.alpn_protocols = alpn_protocols
        .iter()
        .map(|protocol| protocol.to_vec())
        .collect();
    disable_server_resumption(&mut config);
    Ok(Arc::new(config))
}

/// Build a TLS 1.3 client configuration for WSS with a client certificate and
/// a dedicated server trust bundle.  Resumption and early data are disabled.
pub fn load_client_config_from_pem(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    server_ca_pem: &[u8],
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    load_client_config_from_pem_with_alpn(
        certificate_pem,
        private_key_pem,
        server_ca_pem,
        &[b"h2", b"http/1.1"],
    )
}

/// Build a TLS 1.3 client configuration with explicit ALPN.
pub fn load_client_config_from_pem_with_alpn(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    server_ca_pem: &[u8],
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    let certificate_chain = parse_certificates(certificate_pem, "client certificate")?;
    let private_key = parse_private_key(private_key_pem)?;
    let roots = require_root_certificates(server_ca_pem)?;
    let provider = aws_lc_rs_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(private_key)
        .map_err(TlsConfigError::Rustls)?;
    build_client_config_with_signing_key(
        certificate_chain,
        signing_key,
        roots,
        provider,
        alpn_protocols,
    )
}

/// Build a TLS 1.3 client configuration with an already-loaded signing key.
///
/// The certificate chain and signing key are checked with rustls's exact
/// `CertifiedKey::keys_match` comparison before a resolver is installed.
/// Both a mismatch and an unknown public key are rejected; an opaque key is
/// never allowed to reach a live TLS configuration. Resumption and early data
/// remain disabled, matching [`load_client_config_from_pem_with_alpn`].
pub fn load_client_config_from_signing_key_with_alpn(
    certificate_pem: &[u8],
    signing_key: Arc<dyn SigningKey>,
    server_ca_pem: &[u8],
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    let certificate_chain = parse_certificates(certificate_pem, "client certificate")?;
    let roots = require_root_certificates(server_ca_pem)?;
    let provider = aws_lc_rs_provider();
    build_client_config_with_signing_key(
        certificate_chain,
        signing_key,
        roots,
        provider,
        alpn_protocols,
    )
}

/// Build a CloudFront viewer WebSocket client with a classical-compatible
/// credential and server trust store. Require the same hybrid TLS 1.3 key
/// exchange as direct devices, including on replacement data connections.
/// The caller must verify the profile and supply the distribution DNS name.
pub fn load_cloudfront_viewer_config(
    certificate_pem: &[u8],
    signing_key: Arc<dyn SigningKey>,
    server_ca_pem: &[u8],
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    build_client_config_with_signing_key(
        parse_certificates(certificate_pem, "CloudFront viewer certificate")?,
        signing_key,
        require_root_certificates(server_ca_pem)?,
        hybrid_only_provider(),
        &[b"http/1.1"],
    )
}

/// Build a strict direct device mTLS client configuration from a PEM key.
pub fn load_direct_device_client_config_from_pem(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    server_ca_pem: &[u8],
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    load_direct_device_client_config_from_pem_with_alpn(
        certificate_pem,
        private_key_pem,
        server_ca_pem,
        &[b"h2", b"http/1.1"],
    )
}

/// Build a strict direct device mTLS client configuration with explicit ALPN.
/// Present the same chain as the signing-key loader.
pub fn load_direct_device_client_config_from_pem_with_alpn(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    server_ca_pem: &[u8],
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    let certificate_chain =
        parse_certificates(certificate_pem, "direct device client certificate")?;
    validate_ml_dsa_65_certificate_chain(&certificate_chain)?;
    let private_key = parse_private_key(private_key_pem)?;
    let roots = require_ml_dsa_65_root_certificates(server_ca_pem)?;
    let provider = hybrid_only_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(private_key)
        .map_err(TlsConfigError::Rustls)?;
    require_ml_dsa_65_signing_key(signing_key.as_ref())?;
    build_client_config_with_signing_key(
        without_own_roots(certificate_chain),
        signing_key,
        roots,
        provider,
        alpn_protocols,
    )
}

/// Build a strict direct device mTLS client configuration from an already
/// loaded signing key.  This is the hardware-key integration point.
pub fn load_direct_device_client_config_from_signing_key_with_alpn(
    certificate_pem: &[u8],
    signing_key: Arc<dyn SigningKey>,
    server_ca_pem: &[u8],
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    let certificate_chain =
        parse_certificates(certificate_pem, "direct device client certificate")?;
    validate_ml_dsa_65_certificate_chain(&certificate_chain)?;
    let roots = require_ml_dsa_65_root_certificates(server_ca_pem)?;
    require_ml_dsa_65_signing_key(signing_key.as_ref())?;
    build_client_config_with_signing_key(
        without_own_roots(certificate_chain),
        signing_key,
        roots,
        hybrid_only_provider(),
        alpn_protocols,
    )
}

/// Leave out every certificate after the leaf that its own key has signed.
///
/// No verifier can use such a root from the wire: either it trusts that root
/// already, or the root proves nothing (RFC 8446, section 4.4.2). An ML-DSA-65
/// root has 5.5 KiB, and a relay's TLS state keeps a copy of the client's
/// chain as long as the connection lives. A certificate that only has its own
/// name as issuer stays: it can lead from an authority's old key to its new one.
pub(crate) fn without_own_roots(
    chain: Vec<CertificateDer<'static>>,
) -> Vec<CertificateDer<'static>> {
    let mut place = 0_usize;
    chain
        .into_iter()
        .filter(|certificate| {
            place += 1;
            place == 1 || !is_signed_by_its_own_key(certificate)
        })
        .collect()
}

fn is_signed_by_its_own_key(der: &CertificateDer<'_>) -> bool {
    let Ok((_, parsed)) = parse_x509_certificate(der.as_ref()) else {
        return false;
    };
    if parsed.issuer().as_raw() != parsed.subject().as_raw() {
        return false;
    }
    let Ok(certificate) = webpki::EndEntityCert::try_from(der) else {
        return false;
    };
    aws_lc_rs_provider()
        .signature_verification_algorithms
        .all
        .iter()
        .any(|algorithm| {
            certificate
                .verify_signature(
                    *algorithm,
                    parsed.tbs_certificate.as_ref(),
                    &parsed.signature_value.data,
                )
                .is_ok()
        })
}

fn build_client_config_with_signing_key(
    certificate_chain: Vec<CertificateDer<'static>>,
    signing_key: Arc<dyn SigningKey>,
    roots: RootCertStore,
    provider: Arc<CryptoProvider>,
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    let certified_key = CertifiedKey::new(certificate_chain, signing_key);
    certified_key.keys_match().map_err(TlsConfigError::Rustls)?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(TLS13)
        .map_err(TlsConfigError::Rustls)?
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(certified_key)));
    config.alpn_protocols = alpn_protocols
        .iter()
        .map(|protocol| protocol.to_vec())
        .collect();
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

fn require_ml_dsa_65_signing_key(signing_key: &dyn SigningKey) -> Result<(), TlsConfigError> {
    if signing_key
        .choose_scheme(&[SignatureScheme::ML_DSA_65])
        .is_none()
    {
        return Err(TlsConfigError::CertificatePolicy(
            "direct TLS credentials require an ML-DSA-65 signing key",
        ));
    }
    Ok(())
}

/// Build a TLS 1.3 client configuration that verifies the server against a
/// dedicated trust bundle and presents **no** client certificate.
///
/// For a device whose relay sits behind a TLS-terminating proxy: the proxy
/// never forwards a client certificate, so the device proves its key in the
/// protocol instead (`tunnel_protocol::device_proof`).  Server verification
/// is exactly [`load_client_config_from_pem_with_alpn`]'s; resumption and
/// early data are disabled.
pub fn load_server_auth_client_config_from_pem_with_alpn(
    server_ca_pem: &[u8],
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    let roots = require_root_certificates(server_ca_pem)?;
    let provider = aws_lc_rs_provider();
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(TLS13)
        .map_err(TlsConfigError::Rustls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols
        .iter()
        .map(|protocol| protocol.to_vec())
        .collect();
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

/// Build the strict direct client configuration for an embedded key-proof
/// relay.  No client certificate is sent; the caller proves possession of its
/// ML-DSA-65 device key in the protocol after this TLS 1.3 connection opens.
pub fn load_embedded_key_proof_client_config_from_pem_with_alpn(
    server_ca_pem: &[u8],
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    let roots = require_ml_dsa_65_root_certificates(server_ca_pem)?;
    let provider = hybrid_only_provider();
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(TLS13)
        .map_err(TlsConfigError::Rustls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols
        .iter()
        .map(|protocol| protocol.to_vec())
        .collect();
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

/// Build the AWS-LC provider used by the TLS client and server configurations.
///
/// Rustls's `prefer-post-quantum` feature places X25519MLKEM768 first while
/// retaining the classical groups needed by existing credentials and peers.
pub(crate) fn aws_lc_rs_provider() -> Arc<CryptoProvider> {
    Arc::new(crypto::aws_lc_rs::default_provider())
}

/// Tunnel clients and private relay peers share a hybrid-only exchange.
/// Certificate policy is separate so the CloudFront viewer can use P-256.
pub(crate) fn hybrid_only_provider() -> Arc<CryptoProvider> {
    let mut provider = crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

/// A process that already had a `rustls` crypto provider before this one was
/// installed.
///
/// It is an error rather than a shrug: the only way to see it is for something
/// to have installed a provider before the first line of `main`, and whatever
/// that is has decided the process's cryptography instead of this workspace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderAlreadyInstalled;

impl core::fmt::Display for ProviderAlreadyInstalled {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(
            "a rustls crypto provider was already installed before this process chose one",
        )
    }
}

impl std::error::Error for ProviderAlreadyInstalled {}

/// Install AWS-LC as this process's default `rustls` crypto provider.
///
/// **Every binary in this workspace must call this before any TLS work.**
/// `rustls` will only infer a process default when exactly one provider
/// feature is enabled in the build, and a workspace does not control that: a
/// single dependency anywhere in the graph that asks for `aws-lc-rs` turns the
/// inference into a panic — "Could not automatically determine the
/// process-level CryptoProvider" — in binaries that never named that
/// dependency. That is not hypothetical; it is what happened when M8 chunk 3
/// added the pinned ACP HTTP client, whose `reqwest` feature set pulls
/// `rustls/aws-lc-rs` (task row M8-C09).
///
/// Every `rustls` configuration this crate builds already passes an explicit
/// AWS-LC provider, so nothing here depends on the inference for
/// its *choice*. What this fixes is the sites that build a `rustls` config
/// **without** naming a provider, which are not all in this workspace: the
/// nearest one is `redis-rs`'s own `ClientConfig::builder()` on a `rediss://`
/// URL, reached through `tunnel-catalog`.
///
/// # Errors
/// [`ProviderAlreadyInstalled`] when a provider was installed before this
/// call. **Treat it as fatal.** It is the only signal available that something
/// ran before `main` and chose the process's cryptography; swallowing it —
/// which this function used to invite by returning a `bool` nobody read — makes
/// the one observable symptom of that invisible.
pub fn install_process_crypto_provider() -> Result<(), ProviderAlreadyInstalled> {
    crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| ProviderAlreadyInstalled)
}

/// Whether the process's default provider is the AWS-LC one this workspace
/// installs.
///
/// The check uses the provider's secure-random implementation type because
/// cipher-suite lists do not identify a provider. It is a diagnostic check,
/// not a substitute for the stronger `Ok` from
/// [`install_process_crypto_provider`], which says *this* call installed it.
#[must_use]
pub fn process_provider_is_aws_lc_rs() -> bool {
    let Some(installed) = CryptoProvider::get_default() else {
        return false;
    };
    // Discriminate on the secure-random implementation's own type name, not on
    // the cipher-suite list.
    //
    // A cipher-suite-list comparison cannot distinguish AWS-LC from another
    // provider offering the same suites. The secure-random implementation has
    // a distinct concrete type, so its debug name is the useful check.
    //
    // `SecureRandom` is `Debug` and each provider's implementing type is a
    // distinct named struct -- AWS-LC's is `AwsLcRs` -- so the rendered type
    // name separates it from ring where the suite list cannot.
    format!("{:?}", installed.secure_random).starts_with("AwsLcRs")
}

/// Require client certificates chained to the supplied roots using this provider.
pub(crate) fn require_client_ca_with_provider(
    ca_pem: &[u8],
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, TlsConfigError> {
    let roots = Arc::new(require_root_certificates(ca_pem)?);
    WebPkiClientVerifier::builder_with_provider(roots, provider)
        .build()
        .map_err(|error| TlsConfigError::Verifier(error.to_string()))
}

/// Require ML-DSA-65 roots while constructing a rustls client verifier.
pub(crate) fn require_ml_dsa_65_client_ca_with_provider(
    ca_pem: &[u8],
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, TlsConfigError> {
    let roots = Arc::new(require_ml_dsa_65_root_certificates(ca_pem)?);
    WebPkiClientVerifier::builder_with_provider(roots, provider)
        .build()
        .map_err(|error| TlsConfigError::Verifier(error.to_string()))
}

/// Require a fresh handshake after rotation and disable early data.
pub(crate) fn disable_server_resumption(config: &mut ServerConfig) {
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    config.send_half_rtt_data = false;
}

/// Read a nonempty PEM certificate chain. This function does not verify the chain.
pub(crate) fn parse_certificates(
    pem: &[u8],
    description: &'static str,
) -> Result<Vec<CertificateDer<'static>>, TlsConfigError> {
    let mut reader = Cursor::new(pem);
    let certificates = crate::pem::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(TlsConfigError::Pem)?;
    if certificates.is_empty() {
        return Err(TlsConfigError::MissingCertificate(description));
    }
    Ok(certificates)
}

/// Read the first supported PEM private key or return a typed error.
pub(crate) fn parse_private_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, TlsConfigError> {
    let mut reader = Cursor::new(pem);
    crate::pem::private_key(&mut reader)
        .map_err(TlsConfigError::Pem)?
        .ok_or(TlsConfigError::MissingPrivateKey)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_markers_are_exact_and_unambiguous() {
        let device =
            role_from_sans(&[SanName::Uri("urn:agent-tunnel:device:desktop-01".into())]).unwrap();
        assert_eq!(
            device,
            CertificateRole::Device {
                id: "desktop-01".into()
            }
        );

        let peer =
            role_from_sans(&[SanName::Uri("urn:agent-tunnel:peer:relay-02".into())]).unwrap();
        assert_eq!(
            peer,
            CertificateRole::Peer {
                id: "relay-02".into()
            }
        );

        assert!(matches!(
            role_from_sans(&[SanName::Uri("urn:agent-tunnel:device:".into())]),
            Err(TlsIdentityError::EmptyRoleId)
        ));
        assert!(matches!(
            role_from_sans(&[
                SanName::Uri("urn:agent-tunnel:device:a".into()),
                SanName::Uri("urn:agent-tunnel:peer:b".into())
            ]),
            Err(TlsIdentityError::InvalidRole)
        ));
        assert!(matches!(
            role_from_sans(&[SanName::Dns("device.example.test".into())]),
            Err(TlsIdentityError::InvalidRole)
        ));
    }

    #[test]
    fn fingerprint_is_lower_case_hex() {
        let pin = SpkiSha256::from_bytes([0xab; 32]);
        assert_eq!(
            pin.to_hex(),
            "abababababababababababababababababababababababababababababababab"
        );
    }

    #[test]
    fn identity_exposes_observed_certificate_validity_and_serial() {
        let identity = TlsIdentity(Arc::new(Observed {
            role: CertificateRole::Peer {
                id: "relay-01".into(),
            },
            spki_sha256: SpkiSha256::from_bytes([0x42; 32]),
            certificate_serial: "01:02:ff".into(),
            certificate_not_before: 1_700_000_000,
            certificate_expires_at: 1_700_100_000,
            subject: "CN=relay-01".into(),
            subject_alt_names: vec![SanName::Uri("urn:agent-tunnel:peer:relay-01".into())],
        }));

        assert_eq!(identity.certificate_serial(), "01:02:ff");
        assert_eq!(identity.certificate_not_before(), 1_700_000_000);
        assert_eq!(identity.certificate_expires_at(), 1_700_100_000);
    }

    #[test]
    fn generic_signing_key_adapters_fail_closed_for_unknown_or_mismatched_keys() {
        let unknown = Arc::new(SyntheticSigningKey { spki: None });
        assert!(matches!(
            KeyProofSigner::from_signing_key(unknown.clone()),
            Err(KeyProofError::Signing(_))
        ));

        let mismatch = Arc::new(SyntheticSigningKey {
            spki: Some(vec![0x30, 0x00]),
        });
        let mismatch_result = load_client_config_from_signing_key_with_alpn(
            CERTIFICATE_PEM.as_bytes(),
            mismatch,
            CERTIFICATE_PEM.as_bytes(),
            &[b"synthetic"],
        );
        assert!(matches!(
            mismatch_result,
            Err(TlsConfigError::Rustls(rustls::Error::InconsistentKeys(
                rustls::InconsistentKeys::KeyMismatch
            )))
        ));

        let unknown_result = load_client_config_from_signing_key_with_alpn(
            CERTIFICATE_PEM.as_bytes(),
            unknown,
            CERTIFICATE_PEM.as_bytes(),
            &[b"synthetic"],
        );
        assert!(matches!(
            unknown_result,
            Err(TlsConfigError::Rustls(rustls::Error::InconsistentKeys(
                rustls::InconsistentKeys::Unknown
            )))
        ));
    }

    #[test]
    fn generic_signing_key_client_config_matches_certificate_and_reuses_limits() {
        let key = Arc::new(SyntheticSigningKey {
            spki: Some(certificate_spki()),
        });
        let signer = KeyProofSigner::from_signing_key(key.clone()).unwrap();
        assert_eq!(format!("{signer:?}"), "KeyProofSigner(<redacted>)");

        let config = load_client_config_from_signing_key_with_alpn(
            CERTIFICATE_PEM.as_bytes(),
            key,
            CERTIFICATE_PEM.as_bytes(),
            &[b"synthetic"],
        )
        .unwrap();
        assert_eq!(config.alpn_protocols, vec![b"synthetic".to_vec()]);
        assert!(!config.enable_early_data);
    }

    #[test]
    fn cloudfront_certificate_compatibility_keeps_hybrid_only_key_exchange() {
        let cert = CERTIFICATE_PEM.as_bytes();
        let config = load_cloudfront_viewer_config(
            cert,
            Arc::new(SyntheticSigningKey {
                spki: Some(certificate_spki()),
            }),
            cert,
        )
        .expect("viewer credential and matching public key");
        let groups = &config.crypto_provider().kx_groups;
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert!(!config.enable_early_data);
    }

    #[test]
    fn aws_lc_provider_prefers_hybrid_exchange_and_keeps_classical_signatures() {
        let provider = aws_lc_rs_provider();
        assert_eq!(
            provider.kx_groups.first().expect("default kx group").name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|group| { group.name() == rustls::NamedGroup::X25519 })
        );
        assert!(
            provider
                .signature_verification_algorithms
                .mapping
                .iter()
                .any(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_65)
        );
        assert!(
            provider
                .signature_verification_algorithms
                .mapping
                .iter()
                .any(|(scheme, _)| *scheme == SignatureScheme::ECDSA_NISTP256_SHA256)
        );
    }

    #[test]
    fn key_proof_chain_bytes_are_bounded_before_der_parsing() {
        let oversized = CertificateDer::from(vec![0_u8; MAX_KEY_PROOF_CHAIN_BYTES + 1]);
        assert!(matches!(
            validate_certificate_chain_der(&[oversized]),
            Err(KeyProofError::ChainTooLarge)
        ));
    }

    #[test]
    fn direct_policy_rejects_classical_trust_roots() {
        assert!(matches!(
            require_ml_dsa_65_root_certificates(CERTIFICATE_PEM.as_bytes()),
            Err(TlsConfigError::CertificatePolicy(_))
        ));
    }

    #[test]
    fn direct_policy_rejects_classical_key_proof_signers() {
        use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
        use rustls::pki_types::PrivatePkcs8KeyDer;

        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("classical key");
        let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
        assert!(matches!(
            KeyProofSigner::new_ml_dsa_65(&key_der),
            Err(KeyProofError::UnsupportedScheme)
        ));
    }

    /// What a direct exit sends: the root that the relay has anyway is left
    /// out, and everything that a path can need stays, also a certificate that
    /// only looks like a root.
    #[test]
    fn a_direct_exit_sends_its_chain_without_the_root() {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
            PKCS_ML_DSA_65,
        };

        let key = || KeyPair::generate_for(&PKCS_ML_DSA_65).expect("key");
        let authority = |name: &str| {
            let mut params = CertificateParams::default();
            params.distinguished_name.push(DnType::CommonName, name);
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            params
        };
        let root_key = key();
        let root = authority("root").self_signed(&root_key).expect("root");
        let root_issuer = Issuer::new(authority("root"), root_key);
        // The authority's next key, under the same name, signed by the last one.
        let next_key = key();
        let next = authority("root")
            .signed_by(&next_key, &root_issuer)
            .expect("the next key's certificate");
        let next_issuer = Issuer::new(authority("root"), next_key);
        let middle_key = key();
        let middle = authority("middle")
            .signed_by(&middle_key, &next_issuer)
            .expect("intermediate");
        let leaf = CertificateParams::default()
            .signed_by(&key(), &Issuer::new(authority("middle"), middle_key))
            .expect("leaf");
        let der = |certificate: &rcgen::Certificate| certificate.der().clone();

        let whole = vec![der(&leaf), der(&middle), der(&next), der(&root)];
        assert_eq!(super::without_own_roots(whole.clone()), whole[..3]);
        assert_eq!(super::without_own_roots(whole[..3].to_vec()), whole[..3]);
        // Its first certificate is what the exit is, whoever signed it.
        assert_eq!(super::without_own_roots(vec![der(&root)]), [der(&root)]);
    }

    #[test]
    fn ml_dsa_65_key_proof_signs_and_verifies() {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, SanType,
        };
        use rustls::pki_types::PrivatePkcs8KeyDer;

        let ca_key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("ML-DSA CA key");
        let mut ca_params = CertificateParams::default();
        ca_params.distinguished_name.push(DnType::CommonName, "CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).expect("CA certificate");
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("ML-DSA leaf key");
        let mut leaf_params = CertificateParams::new(Vec::<String>::new()).expect("leaf params");
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "device");
        leaf_params.subject_alt_names.push(SanType::URI(
            "urn:agent-tunnel:device:ml-dsa-65"
                .try_into()
                .expect("role URI"),
        ));
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("leaf certificate");

        let ca_pem = ca_cert.pem();
        let chain = vec![CertificateDer::from(leaf_cert.der().to_vec())];
        let key_pem = leaf_key.serialize_pem();
        let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let signer = KeyProofSigner::new_ml_dsa_65(&key_der).expect("ML-DSA signer");
        let (scheme, signature) = signer.sign(b"ml-dsa transcript").expect("ML-DSA signature");
        assert_eq!(scheme, u16::from(SignatureScheme::ML_DSA_65));
        assert!(
            signature.len() > 1024,
            "ML-DSA signature must not be truncated"
        );

        let verifier =
            KeyProofVerifier::from_ml_dsa_65_client_ca_pem(ca_pem.as_bytes()).expect("verifier");
        let identity = verifier
            .verify_device(
                &chain,
                scheme,
                &signature,
                b"ml-dsa transcript",
                std::time::SystemTime::now(),
            )
            .expect("ML-DSA proof");
        assert_eq!(identity.role_id(), "ml-dsa-65");

        let direct_client = load_direct_device_client_config_from_pem_with_alpn(
            leaf_cert.pem().as_bytes(),
            key_pem.as_bytes(),
            ca_pem.as_bytes(),
            &[b"h2"],
        );
        assert!(direct_client.is_ok(), "ML-DSA direct client config");
        let direct_server = load_direct_device_server_config_from_pem_with_alpn(
            leaf_cert.pem().as_bytes(),
            key_pem.as_bytes(),
            ca_pem.as_bytes(),
            &[b"h2"],
        );
        assert!(direct_server.is_ok(), "ML-DSA direct server config");
        let embedded =
            load_embedded_key_proof_client_config_from_pem_with_alpn(ca_pem.as_bytes(), &[b"h2"]);
        assert!(embedded.is_ok(), "ML-DSA embedded-proof client config");
    }

    fn certificate_spki() -> Vec<u8> {
        let mut pem = CERTIFICATE_PEM.as_bytes();
        let certificate = crate::pem::certs(&mut pem).next().unwrap().unwrap();
        let (_, parsed) = parse_x509_certificate(certificate.as_ref()).unwrap();
        parsed.public_key().raw.to_vec()
    }

    #[derive(Debug)]
    struct SyntheticSigningKey {
        spki: Option<Vec<u8>>,
    }

    impl SigningKey for SyntheticSigningKey {
        fn choose_scheme(
            &self,
            _offered: &[SignatureScheme],
        ) -> Option<Box<dyn rustls::sign::Signer>> {
            None
        }

        fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
            self.spki
                .clone()
                .map(rustls::pki_types::SubjectPublicKeyInfoDer::from)
        }

        fn algorithm(&self) -> rustls::SignatureAlgorithm {
            rustls::SignatureAlgorithm::ECDSA
        }
    }

    const CERTIFICATE_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBqDCCAU6gAwIBAgIBBzAKBggqhkjOPQQDAjA6MRswGQYDVQQKDBJMZXQncyBB\n\
dXRoZW50aWNhdGUxGzAZBgNVBAMMEkxBIEludGVybWVkaWF0ZSBDQTAeFw0yMDAx\n\
MTQyMjU1MzNaFw0yMTAxMjMyMjU1MzNaMA0xCzAJBgNVBAMMAkJDMFkwEwYHKoZI\n\
zj0CAQYIKoZIzj0DAQcDQgAE8YnXXfaUgmnMtOXU/IncWalRhebrXmckC8vdgJ1p\n\
5Be5F/3YC8OthxM4+k1M6aEAEFcGzkJiNy6J84y7uzo9M6NyMHAwCQYDVR0TBAIw\n\
ADAfBgNVHSMEGDAWgBRm3WjLa38lbEYCuiCPct0ZaSED2DAOBgNVHQ8BAf8EBAMC\n\
BsAwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0RAQH/BBMwEYEPYmRjQGV4YW1w\n\
bGUuY29tMAoGCCqGSM49BAMCA0gAMEUCIBHda/r1vaL6G3VliL4/Di6YK0Q6bMje\n\
SkC3dFCOOB8TAiEAx/kHSB4urmiZ0NX5r5XarmPk0wmuydBVoU4hBVZ1yhk=\n\
-----END CERTIFICATE-----\n";
}
