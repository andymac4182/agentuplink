//! Local device credential provisioning and mTLS material loading.
//!
//! The client never issues certificates.  `create_csr` generates a private
//! key locally and writes a CSR for an external issuer; `import_certificate`
//! accepts only a certificate whose public key matches that pending key and a
//! separately supplied server CA bundle.

use crate::config::{CredentialConfig, DeviceKeyPolicy, RuntimeConfig};
use crate::ViewerMtlsConfig;
mod viewer_mtls;
use rcgen::{CertificateParams, DnType, KeyPair, SignatureAlgorithm};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::{CertifiedKey, SigningKey};
use std::{
    error::Error,
    fmt,
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};
#[cfg(unix)]
use std::{fs::OpenOptions, io::Write};
use tunnel_device_key::{Error as HardwareKeyError, HardwareKey};
use tunnel_identity::{
    CertificateRole, TlsIdentityError, leaf_identity_from_der,
    pem::{certs, private_key},
};

/// Bound credential inputs before PEM/DER parsing.  ML-DSA-65 keys and
/// certificates are larger than the old P-256 material, but these limits are
/// still small enough to keep a malformed profile from allocating without
/// bound.  The relay's device-proof chain has its own wire limit; these are
/// local file/input limits for the connector.
pub(crate) const MAX_PRIVATE_KEY_BYTES: usize = 16 * 1024;
pub(crate) const MAX_CERTIFICATE_PEM_BYTES: usize = 256 * 1024;
pub(crate) const MAX_CSR_PEM_BYTES: usize = 16 * 1024;

/// Result of creating a local key and CSR.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CsrOutput {
    pub key_path: PathBuf,
    pub csr_path: PathBuf,
    /// The file at `key_path` contains a provider reference.
    pub hardware_backed: bool,
}

/// Result of importing a matching certificate chain and CA bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedCredential {
    pub certificate_path: PathBuf,
    pub server_ca_path: PathBuf,
    pub certificate_count: usize,
    pub ca_certificate_count: usize,
    /// The end-entity certificate's `notBefore`, as unix seconds, when it is
    /// still ahead of this host's clock (task row M6-C54).  Such a
    /// certificate is imported, because a host whose clock is behind sees
    /// every fresh certificate this way and `connect` retries it until it is
    /// valid, but the caller must say so rather than report a plain success.
    pub not_yet_valid_until: Option<i64>,
}

/// Generate a local direct ML-DSA-65 key and PEM CSR without overwriting
/// files.  A validated CloudFront compatibility profile is dispatched to the
/// explicitly named P-256 helper instead.
#[cfg(unix)]
pub fn create_csr(
    config: &RuntimeConfig,
    csr_path: impl AsRef<Path>,
) -> Result<CsrOutput, CredentialError> {
    if config.is_cloudfront_compatibility_profile() {
        return create_cloudfront_csr(config, csr_path);
    }
    create_csr_with_kind(config, csr_path.as_ref(), CsrKind::Direct)
}

/// Generate the P-256 CSR required by the legacy CloudFront viewer
/// compatibility path.  This is deliberately separate from [`create_csr`]:
/// new direct enrollments and renewals use ML-DSA-65, while the existing
/// CloudFront endpoint accepts only the classical P-256 identity.  The
/// configured policy is still honored: hardware policies use the opaque
/// hardware P-256 signer when available, and `PreferHardware` falls back to a
/// software P-256 key exactly as the compatibility profile requires.
#[cfg(unix)]
pub fn create_cloudfront_csr(
    config: &RuntimeConfig,
    csr_path: impl AsRef<Path>,
) -> Result<CsrOutput, CredentialError> {
    config
        .validate_cloudfront_compatibility_profile()
        .map_err(|_| CredentialError::CloudfrontProfileRequired)?;
    create_csr_with_kind(config, csr_path.as_ref(), CsrKind::Cloudfront)
}

/// CloudFront credential creation is unavailable where this crate cannot
/// enforce owner-only credential file modes.
#[cfg(not(unix))]
pub fn create_cloudfront_csr(
    _config: &RuntimeConfig,
    _csr_path: impl AsRef<Path>,
) -> Result<CsrOutput, CredentialError> {
    Err(CredentialError::UnsupportedPlatform(
        "CloudFront credential creation requires an owner-only filesystem ACL on this platform",
    ))
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CsrKind {
    Direct,
    Cloudfront,
}

#[cfg(unix)]
fn create_csr_with_kind(
    config: &RuntimeConfig,
    csr_path: &Path,
    kind: CsrKind,
) -> Result<CsrOutput, CredentialError> {
    let csr_path = csr_path.to_owned();
    let key_path = config.credentials.client_key.clone();
    if key_path.exists() {
        return Err(CredentialError::AlreadyExists(key_path));
    }
    if csr_path.exists() {
        return Err(CredentialError::AlreadyExists(csr_path));
    }
    ensure_parent(&key_path, true)?;
    ensure_parent(&csr_path, false)?;

    let (key_bytes, csr_pem) = match kind {
        CsrKind::Direct => {
            generate_request_with_policy(&config.device_id, config.credentials.key_policy)?
        }
        CsrKind::Cloudfront => generate_cloudfront_request_with_policy(
            &config.device_id,
            config.credentials.key_policy,
        )?,
    };

    let key_bytes = zeroize::Zeroizing::new(key_bytes);
    let hardware_backed = HardwareKey::is_reference(&key_bytes);
    // Write the key first with create_new.  If the second write fails, the
    // key is deliberately left as a pending credential and can be retried
    // without silently replacing it.
    write_new(&key_path, &key_bytes, true)?;
    write_new(&csr_path, csr_pem.as_bytes(), false)?;
    Ok(CsrOutput {
        key_path,
        csr_path,
        hardware_backed,
    })
}

/// Generate a fresh direct CSR using the selected key policy.  Direct
/// enrollment is ML-DSA-65-only: the existing platform hardware providers
/// expose P-256, so they are deliberately not attempted here.  `PreferHardware`
/// therefore selects the ML-DSA-65 software implementation, while
/// `RequireHardware` fails before creating any key material.  The explicit
/// CloudFront compatibility helper below is the only path that uses those
/// P-256 providers.
pub(crate) fn generate_request_with_policy(
    device_id: &str,
    policy: DeviceKeyPolicy,
) -> Result<(Vec<u8>, String), CredentialError> {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, format!("device/{device_id}"));

    match policy {
        DeviceKeyPolicy::Software | DeviceKeyPolicy::PreferHardware => {
            generate_software_request(params, &rcgen::PKCS_ML_DSA_65)
        }
        DeviceKeyPolicy::RequireHardware => Err(CredentialError::HardwareUnavailable),
    }
}

fn generate_software_request(
    params: CertificateParams,
    algorithm: &'static SignatureAlgorithm,
) -> Result<(Vec<u8>, String), CredentialError> {
    let key_pair = KeyPair::generate_for(algorithm)
        .map_err(|error| CredentialError::Provision(error.to_string()))?;
    let csr = params
        .serialize_request(&key_pair)
        .map_err(|error| CredentialError::Provision(error.to_string()))?;
    let csr_pem = csr
        .pem()
        .map_err(|error| CredentialError::Provision(error.to_string()))?;
    if csr_pem.len() > MAX_CSR_PEM_BYTES {
        return Err(CredentialError::InputTooLarge(
            "certificate signing request",
        ));
    }
    let key_pem = key_pair.serialize_pem();
    if key_pem.len() > MAX_PRIVATE_KEY_BYTES {
        return Err(CredentialError::InputTooLarge("private key"));
    }
    Ok((key_pem.into_bytes(), csr_pem))
}

/// Generate a P-256 CSR for an existing CloudFront compatibility endpoint.
/// Hardware policies retain the provider-backed P-256 key and `PreferHardware`
/// falls back to software P-256 when no provider is available.  This classical
/// path is intentionally reachable only through this explicitly named helper;
/// [`generate_request_with_policy`] never falls back from direct ML-DSA-65 to
/// a classical software key.
#[cfg(any(unix, test))]
pub(crate) fn generate_cloudfront_request_with_policy(
    device_id: &str,
    policy: DeviceKeyPolicy,
) -> Result<(Vec<u8>, String), CredentialError> {
    if device_id.parse::<uuid::Uuid>().is_err() {
        return Err(CredentialError::InvalidDeviceId);
    }
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, format!("device/{device_id}"));
    if matches!(&policy, DeviceKeyPolicy::Software) {
        return generate_software_request(params, &rcgen::PKCS_ECDSA_P256_SHA256);
    }
    match HardwareKey::create() {
        Ok((key, reference)) => {
            if reference.len() > MAX_PRIVATE_KEY_BYTES {
                return Err(CredentialError::InputTooLarge("private key"));
            }
            let csr = params
                .serialize_request(&key)
                .map_err(|error| CredentialError::Provision(error.to_string()))?;
            let csr_pem = csr
                .pem()
                .map_err(|error| CredentialError::Provision(error.to_string()))?;
            if csr_pem.len() > MAX_CSR_PEM_BYTES {
                return Err(CredentialError::InputTooLarge(
                    "certificate signing request",
                ));
            }
            Ok((reference, csr_pem))
        }
        Err(HardwareKeyError::Unavailable)
            if matches!(&policy, DeviceKeyPolicy::PreferHardware) =>
        {
            generate_software_request(params, &rcgen::PKCS_ECDSA_P256_SHA256)
        }
        Err(error) => Err(hardware_error(error)),
    }
}

/// Generate a device CSR entirely in memory.
///
/// This is the embedding-facing form used by native adapters.  A device
/// credential is issued for a catalog UUID, so validate that identity before
/// generating any private material.  The returned pair is `(private-key PEM,
/// CSR PEM)` and is never written, logged, or included in an error.
pub fn generate_device_csr(device_id: &str) -> Result<(String, String), CredentialError> {
    let (key, csr) = generate_device_csr_with_policy(device_id, DeviceKeyPolicy::Software)?;
    let pem = String::from_utf8(key)
        .map_err(|_| CredentialError::Provision("generated software key was not UTF-8".into()))?;
    Ok((pem, csr))
}

/// Create a device request in memory with an explicit storage policy.
///
/// Keep the first return value in a private store on this device. It contains
/// a provider reference for hardware, or private PEM for software. Send only
/// the second value (a CSR) to the issuer. Reopen the first value with
/// [`PinnedCredentials::from_device_key`] and the same policy after issuance.
/// A Windows host that abandons an enrollment can remove its persisted key
/// with [`HardwareKey::open`] and [`HardwareKey::delete`].
pub fn generate_device_csr_with_policy(
    device_id: &str,
    policy: DeviceKeyPolicy,
) -> Result<(Vec<u8>, String), CredentialError> {
    if device_id.parse::<uuid::Uuid>().is_err() {
        return Err(CredentialError::InvalidDeviceId);
    }
    generate_request_with_policy(device_id, policy)
}

/// Validate and import an externally issued certificate and server trust
/// bundle.  Destination files are never overwritten by this operation.
///
/// **All or nothing (task row M6-C55).**  Every check, including whether
/// either destination already exists, runs before any file is written, and
/// the two files are then installed together: each is written and synced
/// under a private staging name beside its destination and linked into
/// place without replacing anything, and if the second cannot be installed
/// the first is removed again.  A refusal therefore leaves the profile as it
/// was.  Before M6-C55 the certificate was written first and a refusal on the
/// server CA left it behind, which the next attempt then refused to
/// overwrite.
#[cfg(unix)]
pub fn import_certificate(
    config: &RuntimeConfig,
    certificate_source: impl AsRef<Path>,
    server_ca_source: impl AsRef<Path>,
) -> Result<ImportedCredential, CredentialError> {
    import_certificate_at(
        config,
        certificate_source.as_ref(),
        server_ca_source.as_ref(),
        unix_now(),
    )
}

/// [`import_certificate`] against an explicit clock, so the validity window
/// can be tested deterministically.
#[cfg(unix)]
fn import_certificate_at(
    config: &RuntimeConfig,
    certificate_source: &Path,
    server_ca_source: &Path,
    now_unix: i64,
) -> Result<ImportedCredential, CredentialError> {
    let key = load_signing_key(
        &config.credentials.client_key,
        config.credentials.key_policy,
    )?;
    // A newly generated direct software key is ML-DSA-65.  Keep the
    // classical certificate exception scoped to the validated CloudFront
    // profile; older non-CloudFront classical material remains loadable for
    // migration, but cannot be paired with a new PQ key.
    let require_direct_pq_chain = !config.is_cloudfront_compatibility_profile()
        && key_file_is_ml_dsa65(&config.credentials.client_key)?;
    let certificate_chain = load_certificates(certificate_source)?;
    if certificate_chain.is_empty() {
        return Err(CredentialError::NoCertificates(
            certificate_source.to_owned(),
        ));
    }
    // Every refusal below is classified before any file is installed, so an
    // operator is told which of the certificate's properties is wrong rather
    // than one catch-all "key mismatch" (task row M6-C25).
    verify_certificate_signing_key(&certificate_chain, key)?;
    if require_direct_pq_chain {
        tunnel_identity::validate_ml_dsa_65_certificate_chain(&certificate_chain)
            .map_err(|error| CredentialError::CertificateRefused(error.to_string()))?;
    }
    verify_device_role(&certificate_chain[0], &config.device_id)?;
    let not_yet_valid_until = check_import_validity(&certificate_chain[0], now_unix)?;

    let ca_chain = load_certificates(server_ca_source)?;
    if ca_chain.is_empty() {
        return Err(CredentialError::NoCertificates(server_ca_source.to_owned()));
    }

    let mut installs = Vec::with_capacity(2);
    if certificate_source != config.credentials.client_certificate {
        installs.push((
            certificate_source,
            config.credentials.client_certificate.as_path(),
        ));
    }
    if server_ca_source != config.credentials.server_ca {
        installs.push((server_ca_source, config.credentials.server_ca.as_path()));
    }
    install_new_files(&installs)?;
    Ok(ImportedCredential {
        certificate_path: config.credentials.client_certificate.clone(),
        server_ca_path: config.credentials.server_ca.clone(),
        certificate_count: certificate_chain.len(),
        ca_certificate_count: ca_chain.len(),
        not_yet_valid_until,
    })
}

/// Refuse an end-entity certificate that is already past `notAfter` on this
/// host's clock, and report one whose `notBefore` is still ahead (task row
/// M6-C54).
///
/// The two are deliberately treated differently, matching `connect`: an
/// expired certificate can never become valid, and `connect` exits `3` on it
/// without retrying, so importing it only defers the same refusal; a
/// certificate not yet valid is what a host whose clock is behind sees for
/// every freshly issued certificate, so refusing it would turn clock skew
/// into a failed import, and `connect` retries it until it is valid.
#[cfg(unix)]
pub(crate) fn check_import_validity(
    leaf: &CertificateDer<'_>,
    now_unix: i64,
) -> Result<Option<i64>, CredentialError> {
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|error| CredentialError::CertificateUnparseable(error.to_string()))?;
    let validity = parsed.validity();
    let not_after = validity.not_after.timestamp();
    if not_after <= now_unix {
        return Err(CredentialError::CertificateExpired {
            not_after_unix: not_after,
        });
    }
    let not_before = validity.not_before.timestamp();
    Ok((not_before > now_unix).then_some(not_before))
}

#[cfg(unix)]
pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

/// Check that a client certificate chain is usable with `key`, classifying
/// each refusal separately (task row M6-C25).
///
/// In order: the end-entity certificate must parse as X.509, must be version
/// 3 (the relay's verifier refuses v1 and v2, and only v3 can carry the
/// device role SAN), the private key must be one the TLS provider can sign
/// with, and the certificate's public key must be the key's own.  Only the
/// last of these is reported as [`CredentialError::KeyMismatch`]; before
/// M6-C25 every refusal was, including a v1 certificate whose key matched.
pub fn verify_certificate_key(
    chain: &[CertificateDer<'static>],
    key: PrivateKeyDer<'static>,
) -> Result<(), CredentialError> {
    // Wrapped before anything can return: the DER this function was given
    // is wiped when it returns, on every path -- the refusals of the
    // certificate below included, which return before the key is used.
    let key = zeroize::Zeroizing::new(key);
    verify_certificate_with_signer(chain, || {
        rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
            .map_err(|error| CredentialError::UnsupportedPrivateKey(error.to_string()))
    })
}

/// Check a certificate chain against a software or hardware-backed signer.
/// The signer must expose its public SPKI; opaque keys without that relation
/// are refused by the TLS identity builder before they can reach a socket.
pub fn verify_certificate_signing_key(
    chain: &[CertificateDer<'static>],
    signing_key: std::sync::Arc<dyn SigningKey>,
) -> Result<(), CredentialError> {
    verify_certificate_with_signer(chain, || Ok(signing_key))
}

// Parse the leaf once for either key kind, retaining the certificate-first
// diagnostic order even when the private key is also invalid.
fn verify_certificate_with_signer(
    chain: &[CertificateDer<'static>],
    load: impl FnOnce() -> Result<std::sync::Arc<dyn SigningKey>, CredentialError>,
) -> Result<(), CredentialError> {
    let leaf = chain.first().ok_or_else(|| {
        CredentialError::CertificateUnparseable("the chain has no end-entity certificate".into())
    })?;
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|error| CredentialError::CertificateUnparseable(error.to_string()))?;
    let version = parsed.version();
    if version != x509_parser::x509::X509Version::V3 {
        return Err(CredentialError::UnsupportedCertificateVersion(
            version.0.saturating_add(1),
        ));
    }
    let signing_key = load()?;
    // The same comparison `CertifiedKey::from_der` makes, taken apart so a
    // certificate the TLS stack refuses is not reported as a key mismatch.
    // Hardware identities must also establish an exact SPKI match.
    match CertifiedKey::new(chain.to_vec(), signing_key).keys_match() {
        Ok(()) => Ok(()),
        Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {
            Err(CredentialError::UnsupportedPrivateKey(
                "the signing key did not expose its public key".into(),
            ))
        }
        Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch)) => Err(
            CredentialError::KeyMismatch("the certificate's public key is not this key's".into()),
        ),
        Err(error) => Err(CredentialError::CertificateRefused(error.to_string())),
    }
}

/// Check that the end-entity certificate names `device_id` in its device role
/// URI SAN, which the relay requires of every device session: it refuses a
/// HELLO whose `connector_id` differs from the SAN's identifier.
pub fn verify_device_role(
    leaf: &CertificateDer<'_>,
    device_id: &str,
) -> Result<(), CredentialError> {
    let identity = leaf_identity_from_der(leaf.as_ref()).map_err(|error| match error {
        TlsIdentityError::Certificate(detail) => CredentialError::CertificateUnparseable(detail),
        other => CredentialError::MissingDeviceRole(other.to_string()),
    })?;
    let CertificateRole::Device { id } = identity.role() else {
        return Err(CredentialError::MissingDeviceRole(
            "the certificate carries a relay peer role, not a device role".into(),
        ));
    };
    // Compare as the relay does: it parses the SAN identifier and the HELLO's
    // `connector_id` (which is `device_id`) with `str::parse::<Uuid>` and
    // compares the values (`begin_register_control` and `validate_hello` in
    // `crates/tunnel-relay-engine/src/actor.rs`; `provision-catalog` parses
    // `device.id` the same way).  A byte comparison refused an uppercase or
    // hyphen-less `device_id` the relay accepts.  No crate shared by the
    // client and the relay holds this parse, so it is repeated here.
    let Ok(certificate) = id.parse::<uuid::Uuid>() else {
        return Err(CredentialError::MissingDeviceRole(format!(
            "the device role SAN names {id:?}, which is not a UUID; the relay refuses it"
        )));
    };
    let Ok(configured) = device_id.parse::<uuid::Uuid>() else {
        return Err(CredentialError::DeviceIdNotUuid(device_id.to_owned()));
    };
    if certificate == configured {
        Ok(())
    } else {
        Err(CredentialError::DeviceIdMismatch {
            certificate: id.clone(),
            configured: device_id.to_owned(),
        })
    }
}

/// Local key creation is disabled until this platform has an owner-only ACL implementation.
#[cfg(not(unix))]
pub fn create_csr(
    _config: &RuntimeConfig,
    _csr_path: impl AsRef<Path>,
) -> Result<CsrOutput, CredentialError> {
    Err(CredentialError::UnsupportedPlatform(
        "credential creation requires an owner-only filesystem ACL on this platform",
    ))
}

/// Local credential import is disabled until this platform has an owner-only ACL implementation.
#[cfg(not(unix))]
pub fn import_certificate(
    _config: &RuntimeConfig,
    _certificate_source: impl AsRef<Path>,
    _server_ca_source: impl AsRef<Path>,
) -> Result<ImportedCredential, CredentialError> {
    Err(CredentialError::UnsupportedPlatform(
        "credential import requires an owner-only filesystem ACL on this platform",
    ))
}

/// Build the compatibility rustls client configuration from local PEM files.
///
/// This is the compatibility path for legacy integration callers. A tunnel
/// should use [`load_client_config_for_profile`] for hybrid-only exchange. New
/// direct profiles should call [`load_direct_device_client_config`], which
/// requires ML-DSA-65 certificates, roots and signing keys.
///
/// When the credentials are [pinned](CredentialConfig::pin) the pinned bytes
/// are used and no file is read, so every session and every data-socket
/// rotation of one supervisor uses the pair it started with (M0-07).
pub fn load_client_config(
    credentials: &CredentialConfig,
) -> Result<std::sync::Arc<rustls::ClientConfig>, CredentialError> {
    load_compatibility_client_config(credentials)
}

fn load_compatibility_client_config(
    credentials: &CredentialConfig,
) -> Result<std::sync::Arc<rustls::ClientConfig>, CredentialError> {
    let pinned = pinned_or_read(credentials)?;
    let signing_key = pinned.signer_for_policy(credentials.key_policy)?;
    tunnel_identity::load_client_config_from_signing_key_with_alpn(
        &pinned.certificate_pem,
        signing_key,
        &pinned.server_ca_pem,
        &[b"http/1.1"],
    )
    .map_err(|error| CredentialError::Tls(error.to_string()))
}

/// Build the classical compatibility configuration for the validated
/// CloudFront profile.  Taking the complete runtime profile is intentional:
/// callers cannot select this exception from a generic credential path and
/// must satisfy the exact CloudFront edge and endpoint checks first.
pub fn load_cloudfront_client_config(
    config: &RuntimeConfig,
) -> Result<std::sync::Arc<rustls::ClientConfig>, CredentialError> {
    config
        .validate_cloudfront_compatibility_profile()
        .map_err(|_| CredentialError::CloudfrontProfileRequired)?;
    let credentials = &config.credentials;
    let pinned = pinned_or_read(credentials)?;
    let signing_key = pinned.signer_for_policy(credentials.key_policy)?;
    tunnel_identity::load_cloudfront_viewer_config(
        &pinned.certificate_pem,
        signing_key,
        &pinned.server_ca_pem,
    )
    .map_err(|error| CredentialError::Tls(error.to_string()))
}

/// Build the strict direct-device mTLS client configuration.
///
/// Direct software credentials are ML-DSA-65 from generation through renewal;
/// the identity layer rejects a classical certificate, classical trust root,
/// or non-ML-DSA signing key before a socket can be opened.
pub fn load_direct_device_client_config(
    credentials: &CredentialConfig,
) -> Result<std::sync::Arc<rustls::ClientConfig>, CredentialError> {
    let pinned = pinned_or_read(credentials)?;
    let signing_key = pinned.signer_for_policy(credentials.key_policy)?;
    tunnel_identity::load_direct_device_client_config_from_signing_key_with_alpn(
        &pinned.certificate_pem,
        signing_key,
        &pinned.server_ca_pem,
        &[b"http/1.1"],
    )
    .map_err(|error| CredentialError::Tls(error.to_string()))
}

/// Build the mTLS client configuration selected by a complete runtime
/// profile.  The CloudFront shape is the only route to the classical loader;
/// every other runtime profile uses the strict ML-DSA-65 direct loader.
pub fn load_client_config_for_profile(
    config: &RuntimeConfig,
) -> Result<std::sync::Arc<rustls::ClientConfig>, CredentialError> {
    if config.is_cloudfront_compatibility_profile() {
        load_cloudfront_client_config(config)
    } else {
        load_direct_device_client_config(&config.credentials)
    }
}

/// The profile's pinned credentials, or one read of its three files.
pub(crate) fn pinned_or_read(
    credentials: &CredentialConfig,
) -> Result<PinnedCredentials, CredentialError> {
    match &credentials.pinned {
        Some(pinned) => {
            pinned.signer_for_policy(credentials.key_policy)?;
            Ok(pinned.clone())
        }
        None => PinnedCredentials::read(credentials),
    }
}

/// Build the rustls client configuration for the key-proof profile (task row
/// E1-06): the same strict server verification as [`load_client_config`] and
/// **no** client certificate, because the relay's TLS terminator would not
/// forward one.  The device key is proved in the protocol instead.
pub fn load_key_proof_client_config(
    credentials: &CredentialConfig,
) -> Result<std::sync::Arc<rustls::ClientConfig>, CredentialError> {
    let pinned = pinned_or_read(credentials)?;
    // Verification of the server-only TLS leg does not compare the client
    // certificate to its key. Reject a mismatched proof pair before dialing.
    verify_certificate_signing_key(
        &pinned.certificate_chain()?,
        std::sync::Arc::clone(&pinned.signing_key),
    )?;
    tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(
        pinned.server_ca_pem(),
        &[b"http/1.1"],
    )
    .map_err(|error| CredentialError::Tls(error.to_string()))
}

/// Build the embedded key-proof TLS client configuration.  The relay's
/// server identity may be public WebPKI or another configured server CA, so
/// this TLS leg keeps the generic root loader.  The *inner device proof* is
/// strict ML-DSA-65 through [`PinnedCredentials::direct_key_proof_signer`].
/// CloudFront mTLS does not use this function.
pub fn load_embedded_key_proof_client_config(
    credentials: &CredentialConfig,
) -> Result<std::sync::Arc<rustls::ClientConfig>, CredentialError> {
    load_key_proof_tls(credentials, None, std::time::SystemTime::now())
}

pub(crate) fn load_key_proof_tls(
    credentials: &CredentialConfig,
    viewer: Option<&crate::ViewerMtlsConfig>,
    now: std::time::SystemTime,
) -> Result<std::sync::Arc<rustls::ClientConfig>, CredentialError> {
    let pinned = pinned_or_read(credentials)?;
    let chain = pinned.certificate_chain()?;
    tunnel_identity::validate_ml_dsa_65_certificate_chain(&chain)
        .map_err(|error| CredentialError::CertificateRefused(error.to_string()))?;
    pinned.direct_key_proof_signer()?;
    verify_certificate_signing_key(&chain, std::sync::Arc::clone(&pinned.signing_key))?;
    if let Some(viewer) = viewer {
        return viewer_mtls::client_config(viewer, &chain[0], pinned.server_ca_pem(), now);
    }
    tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(
        pinned.server_ca_pem(),
        &[b"http/1.1"],
    )
    .map_err(|error| CredentialError::Tls(error.to_string()))
}

/// Build a separate client TLS configuration for a WebSocket gateway identity.
/// The caller supplies the server trust bundle independently from this
/// identity; this configuration is selected only for the configured origin.
pub(crate) fn load_viewer_tls_client_config(
    config: &RuntimeConfig,
    pinned: &PinnedCredentials,
    now: std::time::SystemTime,
) -> Result<Option<std::sync::Arc<rustls::ClientConfig>>, CredentialError> {
    let Some(viewer) = viewer_mtls_config(config)? else {
        return Ok(None);
    };
    let chain = pinned.certificate_chain()?;
    let device = chain
        .first()
        .ok_or_else(|| CredentialError::CertificateUnparseable("device certificate".into()))?;
    let client_tls = viewer_mtls::client_config(
        &viewer,
        device,
        pinned.server_ca_pem(),
        now,
    )?;
    Ok(Some(client_tls))
}

fn viewer_mtls_config(
    config: &RuntimeConfig,
) -> Result<Option<ViewerMtlsConfig>, CredentialError> {
    let connection_pair = match (
        config.connection.tls_client_certificate.as_ref(),
        config.connection.tls_client_key.as_ref(),
    ) {
        (Some(client_certificate), Some(client_key)) => Some(ViewerMtlsConfig {
            client_certificate: client_certificate.clone(),
            client_key: client_key.clone(),
        }),
        (None, None) => None,
        _ => return Err(CredentialError::Tls("invalid viewer mTLS profile".into())),
    };
    match (&config.viewer_mtls, connection_pair) {
        (Some(_), Some(_)) => Err(CredentialError::Tls(
            "configure one viewer mTLS profile".into(),
        )),
        (Some(viewer), None) => Ok(Some(viewer.clone())),
        (None, viewer) => Ok(viewer),
    }
}

/// Build the direct key-proof TLS configuration selected by a complete
/// runtime profile. Key-proof profiles are never CloudFront mTLS profiles;
/// their server TLS roots stay generic while the inner proof is ML-DSA-65.
/// A configured viewer pair authenticates only the configured WSS gateway.
/// Use the exit's scoped transport to connect with that pair.
pub fn load_key_proof_client_config_for_profile(
    config: &RuntimeConfig,
) -> Result<std::sync::Arc<rustls::ClientConfig>, CredentialError> {
    let viewer = viewer_mtls_config(config)?;
    if viewer.is_some() {
        config
            .validate()
            .map_err(|_| CredentialError::Tls("invalid viewer mTLS profile".into()))?;
    }
    load_key_proof_tls(
        &config.credentials,
        viewer.as_ref(),
        std::time::SystemTime::now(),
    )
}

/// Offline check of the gateway pair, device proof and server trust for
/// profiles with viewer mTLS. Does not contact the gateway or any issuer.
pub fn check_viewer_mtls(
    config: &RuntimeConfig,
    now: std::time::SystemTime,
) -> Result<(), CredentialError> {
    config
        .validate()
        .map_err(|_| CredentialError::Tls("invalid viewer mTLS profile".into()))?;
    let viewer = viewer_mtls_config(config)?
        .ok_or_else(|| CredentialError::Tls("missing viewer mTLS profile".into()))?;
    load_key_proof_tls(&config.credentials, Some(&viewer), now).map(drop)
}

/// The bytes of a profile's certificate chain, key material and server trust,
/// read once (task row M0-07). The key bytes are either software PEM or a
/// provider-owned hardware reference; the private key never enters this
/// struct for a hardware profile.
///
/// `connect` pins these when it starts.  Before M0-07 every session and
/// every data-socket rotation re-read the three files, so a credential
/// replaced on disk under a running supervisor was picked up piecemeal at
/// the next rotation or reconnect -- and one read between the two renames of
/// a renewal would have paired the new certificate with the old key.  The
/// operator contract is that configuration and credentials take effect only
/// through a stop and a start; pinning is what makes that true.
///
/// `Debug` shows only lengths: the key bytes must never reach a log.
pub struct PinnedCredentials {
    certificate_pem: std::sync::Arc<[u8]>,
    /// Wiped when the last clone is dropped. This covers only this copy:
    /// the TLS configuration and key-proof signer share the parsed signer.
    key_pem: std::sync::Arc<zeroize::Zeroizing<Vec<u8>>>,
    server_ca_pem: std::sync::Arc<[u8]>,
    signing_key: std::sync::Arc<dyn SigningKey>,
    key_storage: KeyStorage,
}

impl Clone for PinnedCredentials {
    fn clone(&self) -> Self {
        Self {
            certificate_pem: std::sync::Arc::clone(&self.certificate_pem),
            key_pem: std::sync::Arc::clone(&self.key_pem),
            server_ca_pem: std::sync::Arc::clone(&self.server_ca_pem),
            signing_key: std::sync::Arc::clone(&self.signing_key),
            key_storage: self.key_storage,
        }
    }
}

impl PartialEq for PinnedCredentials {
    fn eq(&self, other: &Self) -> bool {
        self.certificate_pem == other.certificate_pem
            && self.key_pem.as_ref().as_slice() == other.key_pem.as_ref().as_slice()
            && self.server_ca_pem == other.server_ca_pem
            && self.key_storage == other.key_storage
    }
}

impl Eq for PinnedCredentials {}

impl PinnedCredentials {
    /// Read the three files the profile names, with the same errors a
    /// session's own read reports.
    pub fn read(credentials: &CredentialConfig) -> Result<Self, CredentialError> {
        let key_pem = zeroize::Zeroizing::new(read_bounded(
            &credentials.client_key,
            MAX_PRIVATE_KEY_BYTES,
            "private key",
        )?);
        // Validate the policy and provider envelope at the same snapshot used
        // for the pinned bytes.  This prevents a required-hardware profile
        // from starting with a PEM key and prevents a hardware reference from
        // being silently treated as software after a policy edit.
        let (signing_key, key_storage) = signing_key_from_bytes(&key_pem, credentials.key_policy)?;
        Ok(Self {
            certificate_pem: read_bounded(
                &credentials.client_certificate,
                MAX_CERTIFICATE_PEM_BYTES,
                "certificate PEM",
            )?
            .into(),
            key_pem: std::sync::Arc::new(key_pem),
            server_ca_pem: read_bounded(
                &credentials.server_ca,
                MAX_CERTIFICATE_PEM_BYTES,
                "server CA PEM",
            )?
            .into(),
            signing_key,
            key_storage,
        })
    }

    /// Pin credentials held in memory: the certificate chain, software private
    /// key and server trust bundle as PEM (task row E1-06).
    ///
    /// For an embedding application that keeps the device key in its own
    /// store (an OS keychain, an encrypted profile) and never writes it to a
    /// file.  A profile whose credentials are pinned this way reads no
    /// credential file: set [`CredentialConfig::pinned`] to the result.
    ///
    /// # Errors
    /// PEM that holds no certificate or no private key, or a key that is not
    /// the certificate's.
    pub fn from_pem(
        certificate_pem: &[u8],
        key_pem: &[u8],
        server_ca_pem: &[u8],
    ) -> Result<Self, CredentialError> {
        Self::from_pem_owning_key(certificate_pem, key_pem.to_vec(), server_ca_pem)
    }

    /// [`Self::from_pem`], taking the key's buffer instead of copying it:
    /// `key_pem` itself becomes the pinned copy and is wiped when the last
    /// clone is dropped -- or here, if the credentials are refused.  For a
    /// host that received the key in a buffer of its own (an embedding
    /// addon), so that no unwiped second copy is left behind.
    ///
    /// # Errors
    /// As [`Self::from_pem`].
    pub fn from_pem_owning_key(
        certificate_pem: &[u8],
        key_pem: Vec<u8>,
        server_ca_pem: &[u8],
    ) -> Result<Self, CredentialError> {
        Self::from_device_key(
            certificate_pem,
            key_pem,
            server_ca_pem,
            DeviceKeyPolicy::Software,
        )
    }

    /// Pin one device's certificate and software key while sharing an
    /// immutable server trust bundle across many devices. The device key
    /// is wiped on rejection or when its last owner drops it. Each call
    /// validates the full input just like [`Self::from_pem_owning_key`].
    ///
    /// # Errors
    /// As [`Self::from_pem`].
    pub fn from_pem_with_shared_ca(
        certificate_pem: &[u8],
        key_pem: Vec<u8>,
        server_ca_pem: std::sync::Arc<[u8]>,
    ) -> Result<Self, CredentialError> {
        Self::pin_device(
            certificate_pem,
            key_pem,
            server_ca_pem,
            DeviceKeyPolicy::Software,
        )
    }

    /// Pin an externally issued chain, an opaque hardware reference or
    /// software PEM and a server trust bundle without accessing profile files.
    /// Reopening a hardware reference never falls back to a software key.
    /// Set [`CredentialConfig::key_policy`] to the same policy on the profile.
    pub fn from_device_key(
        certificate_pem: &[u8],
        key: Vec<u8>,
        server_ca_pem: &[u8],
        policy: DeviceKeyPolicy,
    ) -> Result<Self, CredentialError> {
        Self::pin_device(certificate_pem, key, server_ca_pem, policy)
    }

    fn pin_device(
        certificate_pem: &[u8],
        key: Vec<u8>,
        server_ca_pem: impl AsRef<[u8]> + Into<std::sync::Arc<[u8]>>,
        policy: DeviceKeyPolicy,
    ) -> Result<Self, CredentialError> {
        let key = zeroize::Zeroizing::new(key);
        if certificate_pem.len() > MAX_CERTIFICATE_PEM_BYTES {
            return Err(CredentialError::InputTooLarge("certificate PEM"));
        }
        if server_ca_pem.as_ref().len() > MAX_CERTIFICATE_PEM_BYTES {
            return Err(CredentialError::InputTooLarge("server CA PEM"));
        }
        let (signing_key, key_storage) = signing_key_from_bytes(&key, policy)?;
        let pinned = Self {
            certificate_pem: certificate_pem.into(),
            key_pem: std::sync::Arc::new(key),
            server_ca_pem: server_ca_pem.into(),
            signing_key,
            key_storage,
        };
        let chain = pinned.certificate_chain()?;
        if chain.is_empty() {
            return Err(CredentialError::InvalidPem(
                "no certificate in the PEM input".into(),
            ));
        }
        verify_certificate_signing_key(&chain, std::sync::Arc::clone(&pinned.signing_key))?;
        if certificates_from_pem(&pinned.server_ca_pem)?.is_empty() {
            return Err(CredentialError::InvalidPem(
                "no certificate in the server CA input".into(),
            ));
        }
        Ok(pinned)
    }

    /// Exercise the platform P-256 signer in the Unix hardware renewal test.
    #[cfg(all(test, unix))]
    pub(crate) fn key_proof_signer(
        &self,
    ) -> Result<tunnel_identity::KeyProofSigner, CredentialError> {
        tunnel_identity::KeyProofSigner::from_signing_key(std::sync::Arc::clone(&self.signing_key))
            .map_err(|error| CredentialError::Tls(error.to_string()))
    }

    /// Load the direct-device key-proof signer and require ML-DSA-65.
    pub(crate) fn direct_key_proof_signer(
        &self,
    ) -> Result<tunnel_identity::KeyProofSigner, CredentialError> {
        tunnel_identity::KeyProofSigner::from_signing_key_ml_dsa_65(std::sync::Arc::clone(
            &self.signing_key,
        ))
        .map_err(|error| CredentialError::Tls(error.to_string()))
    }

    fn signer_for_policy(
        &self,
        policy: DeviceKeyPolicy,
    ) -> Result<std::sync::Arc<dyn SigningKey>, CredentialError> {
        match (policy, self.key_storage) {
            (DeviceKeyPolicy::Software, KeyStorage::Hardware) => {
                Err(CredentialError::HardwareDisallowed)
            }
            (DeviceKeyPolicy::RequireHardware, KeyStorage::Software) => {
                Err(CredentialError::HardwareRequired)
            }
            _ => Ok(std::sync::Arc::clone(&self.signing_key)),
        }
    }

    /// The pinned server trust bundle, as PEM.
    pub(crate) fn server_ca_pem(&self) -> &[u8] {
        &self.server_ca_pem
    }

    /// The pinned certificate chain.
    pub fn certificate_chain(&self) -> Result<Vec<CertificateDer<'static>>, CredentialError> {
        certificates_from_pem(&self.certificate_pem)
    }

    /// Whether the pinned private key is the pinned certificate's, by the
    /// check `credentials import` applies.
    #[must_use]
    pub fn pair_matches(&self) -> bool {
        let Ok(chain) = self.certificate_chain() else {
            return false;
        };
        verify_certificate_signing_key(&chain, std::sync::Arc::clone(&self.signing_key)).is_ok()
    }
}

impl fmt::Debug for PinnedCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PinnedCredentials")
            .field("certificate_bytes", &self.certificate_pem.len())
            .field("key", &"<redacted>")
            .field("server_ca_bytes", &self.server_ca_pem.len())
            .finish()
    }
}

/// Parse every certificate in a PEM buffer.
pub(crate) fn certificates_from_pem(
    pem: &[u8],
) -> Result<Vec<CertificateDer<'static>>, CredentialError> {
    if pem.len() > MAX_CERTIFICATE_PEM_BYTES {
        return Err(CredentialError::InputTooLarge("certificate PEM"));
    }
    let mut unread = pem;
    certs(&mut unread)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| CredentialError::InvalidPem(error.to_string()))
}

/// Parse the first private key in a PEM buffer.
///
/// Read straight from the slice, which is its own `BufRead`: a `BufReader`
/// around it would copy the PEM into a buffer of its own that nothing wipes.
/// (The PEM parser's own line and base64 buffers are outside this crate.)
pub(crate) fn private_key_from_pem(pem: &[u8]) -> Result<PrivateKeyDer<'static>, CredentialError> {
    if pem.len() > MAX_PRIVATE_KEY_BYTES {
        return Err(CredentialError::InputTooLarge("private key"));
    }
    let mut unread = pem;
    private_key(&mut unread)
        .map_err(|error| CredentialError::InvalidPem(error.to_string()))?
        .ok_or_else(|| CredentialError::InvalidPem("no private key in the PEM input".into()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KeyStorage {
    Software,
    Hardware,
}

/// Read one bounded credential file.  The length is checked both before and
/// after the read so a file that grows between metadata and read cannot turn
/// a local profile into an unbounded allocation.
pub(crate) fn read_bounded(
    path: &Path,
    limit: usize,
    kind: &'static str,
) -> Result<Vec<u8>, CredentialError> {
    let metadata = fs::metadata(path).map_err(CredentialError::Io)?;
    if !metadata.is_file() {
        return Err(CredentialError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "credential path is not a regular file",
        )));
    }
    if metadata.len() > u64::try_from(limit).unwrap_or(u64::MAX) {
        return Err(CredentialError::InputTooLarge(kind));
    }
    let file = File::open(path).map_err(CredentialError::Io)?;
    let mut bytes = Vec::with_capacity(limit.min(4096));
    file.take(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(CredentialError::Io)?;
    if bytes.len() > limit {
        return Err(CredentialError::InputTooLarge(kind));
    }
    Ok(bytes)
}

fn hardware_error(error: HardwareKeyError) -> CredentialError {
    match error {
        HardwareKeyError::Unavailable => CredentialError::HardwareUnavailable,
        HardwareKeyError::InvalidReference => CredentialError::HardwareInvalidReference,
        HardwareKeyError::OperationFailed => CredentialError::HardwareOperationFailed,
    }
}

fn signing_key_from_bytes(
    bytes: &[u8],
    policy: DeviceKeyPolicy,
) -> Result<(std::sync::Arc<dyn SigningKey>, KeyStorage), CredentialError> {
    if bytes.len() > MAX_PRIVATE_KEY_BYTES {
        return Err(CredentialError::InputTooLarge("private key"));
    }
    // A valid provider envelope is never passed to a PEM parser.  Once such
    // an envelope is on disk, reopening it is mandatory even if an operator
    // later changes the profile policy to `software`.
    if HardwareKey::contains_marker(bytes) {
        if !HardwareKey::is_reference(bytes) {
            return Err(CredentialError::HardwareInvalidReference);
        }
        if matches!(&policy, DeviceKeyPolicy::Software) {
            return Err(CredentialError::HardwareDisallowed);
        }
        let key = HardwareKey::open(bytes).map_err(hardware_error)?;
        return Ok((std::sync::Arc::new(key), KeyStorage::Hardware));
    }
    if matches!(&policy, DeviceKeyPolicy::RequireHardware) {
        return Err(CredentialError::HardwareRequired);
    }
    let key = zeroize::Zeroizing::new(private_key_from_pem(bytes)?);
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|error| CredentialError::UnsupportedPrivateKey(error.to_string()))?;
    Ok((signing_key, KeyStorage::Software))
}

/// Load a software PEM key or a hardware reference into the common rustls
/// signing-key interface.  A hardware reference is always reopened as
/// hardware; the policy only controls whether a new/loadable software key is
/// accepted.
pub fn load_signing_key(
    path: impl AsRef<Path>,
    policy: DeviceKeyPolicy,
) -> Result<std::sync::Arc<dyn SigningKey>, CredentialError> {
    let bytes = zeroize::Zeroizing::new(read_bounded(
        path.as_ref(),
        MAX_PRIVATE_KEY_BYTES,
        "private key",
    )?);
    signing_key_from_bytes(&bytes, policy).map(|(key, _)| key)
}

pub(crate) fn key_file_is_hardware(path: impl AsRef<Path>) -> Result<bool, CredentialError> {
    let bytes = zeroize::Zeroizing::new(read_bounded(
        path.as_ref(),
        MAX_PRIVATE_KEY_BYTES,
        "private key",
    )?);
    if HardwareKey::contains_marker(&bytes) && !HardwareKey::is_reference(&bytes) {
        return Err(CredentialError::HardwareInvalidReference);
    }
    Ok(HardwareKey::is_reference(&bytes))
}

/// Whether a software key file is an ML-DSA-65 key.  Hardware references are
/// intentionally reported as false: platform providers currently expose a
/// P-256 key and are handled by the separate hardware policy path.
pub(crate) fn key_file_is_ml_dsa65(path: impl AsRef<Path>) -> Result<bool, CredentialError> {
    let bytes = zeroize::Zeroizing::new(read_bounded(
        path.as_ref(),
        MAX_PRIVATE_KEY_BYTES,
        "private key",
    )?);
    if HardwareKey::contains_marker(&bytes) {
        if !HardwareKey::is_reference(&bytes) {
            return Err(CredentialError::HardwareInvalidReference);
        }
        return Ok(false);
    }
    let pem = std::str::from_utf8(&bytes).map_err(|_| {
        CredentialError::UnsupportedPrivateKey("private key is not UTF-8 PEM".into())
    })?;
    let key = KeyPair::from_pem(pem)
        .map_err(|error| CredentialError::UnsupportedPrivateKey(error.to_string()))?;
    Ok(key.algorithm() == &rcgen::PKCS_ML_DSA_65)
}

/// Read certificates from a PEM file, retaining owned DER bytes.
pub fn load_certificates(
    path: impl AsRef<Path>,
) -> Result<Vec<CertificateDer<'static>>, CredentialError> {
    let bytes = read_bounded(path.as_ref(), MAX_CERTIFICATE_PEM_BYTES, "certificate PEM")?;
    certificates_from_pem(&bytes)
}

/// Read one supported PKCS#8/RSA/SEC1 private key from PEM.
pub fn load_private_key(path: impl AsRef<Path>) -> Result<PrivateKeyDer<'static>, CredentialError> {
    let bytes = read_bounded(path.as_ref(), MAX_PRIVATE_KEY_BYTES, "private key")?;
    let mut unread = bytes.as_slice();
    private_key(&mut unread)
        .map_err(|error| CredentialError::InvalidPem(error.to_string()))?
        .ok_or_else(|| CredentialError::NoPrivateKey(path.as_ref().to_owned()))
}

#[cfg(unix)]
pub(crate) fn ensure_parent(path: &Path, private: bool) -> Result<(), CredentialError> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            fs::create_dir_all(parent).map_err(CredentialError::Io)?;
            if private {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                        .map_err(CredentialError::Io)?;
                }
                #[cfg(not(unix))]
                {
                    return Err(CredentialError::UnsupportedPlatform(
                        "private credential storage requires owner-only filesystem ACLs",
                    ));
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(unix)]
pub(crate) fn write_new(path: &Path, bytes: &[u8], private: bool) -> Result<(), CredentialError> {
    #[cfg(not(unix))]
    if private {
        return Err(CredentialError::UnsupportedPlatform(
            "private credential storage requires owner-only filesystem ACLs",
        ));
    }

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            CredentialError::AlreadyExists(path.to_owned())
        } else {
            CredentialError::Io(error)
        }
    })?;
    file.write_all(bytes).map_err(CredentialError::Io)?;
    file.sync_all().map_err(CredentialError::Io)
}

/// Install every `(source, destination)` pair, or none of them (task row
/// M6-C55).
///
/// 1. Every destination is checked first.  One that already holds exactly
///    its source's bytes is treated as installed and skipped -- the state a
///    crash between two links leaves, so the same import re-run completes it
///    (review of M6-C55); one that holds anything else is refused, naming it,
///    and nothing has been written.
/// 2. Staging files an earlier import left behind by crashing (named
///    `.<file>.import-<pid>-<n>` beside the destination) are removed once
///    they are more than [`STALE_STAGING_AGE`] old.
/// 3. Each remaining source is copied to a staging file beside its
///    destination (`create_new`, then synced), so a destination never appears
///    holding a partial file.
/// 4. Each staging file is hard-linked to its destination, and the directory
///    is synced.  `link` fails rather than replacing an existing name, so a
///    destination created concurrently after step 1 is still never
///    overwritten.  A filesystem without hard links (exFAT, some SMB and FUSE
///    mounts) falls back to writing the destination with `create_new`: still
///    never overwriting, but a crash mid-write can leave a partial file, which
///    the next import refuses by name rather than trusting.
/// 5. If any step fails, every destination installed by this call is removed
///    again -- it did not exist before, because its link or `create_new`
///    succeeded -- and every staging file is removed on every path.
///
/// All-or-nothing therefore holds for every **refusal**; a **crash** can
/// leave the first file installed and a staging file behind, which re-running
/// the same import completes and cleans up.
#[cfg(unix)]
fn install_new_files(installs: &[(&Path, &Path)]) -> Result<(), CredentialError> {
    let mut pending = Vec::with_capacity(installs.len());
    for (source, destination) in installs {
        match fs::symlink_metadata(destination) {
            Ok(_) => {
                let installed =
                    read_bounded(destination, MAX_CERTIFICATE_PEM_BYTES, "credential PEM")?;
                let wanted = read_bounded(source, MAX_CERTIFICATE_PEM_BYTES, "credential PEM")?;
                if installed != wanted {
                    return Err(CredentialError::AlreadyExists((*destination).to_owned()));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                pending.push((*source, *destination));
            }
            Err(error) => return Err(CredentialError::Io(error)),
        }
    }
    for (_, destination) in &pending {
        remove_stale_staging(destination);
    }
    stage_and_link(&pending)
}

/// How old a leftover staging file must be before an import removes it, so a
/// concurrent import's live staging file is left alone.
#[cfg(unix)]
const STALE_STAGING_AGE: std::time::Duration = std::time::Duration::from_secs(60);

/// Remove `.<file>.import-*` staging files beside `destination` that are
/// older than [`STALE_STAGING_AGE`].  Best effort: a failure here leaves a
/// stray file, never a changed credential.
#[cfg(unix)]
fn remove_stale_staging(destination: &Path) {
    let (Some(parent), Some(name)) = (destination.parent(), destination.file_name()) else {
        return;
    };
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let prefix = format!(".{}.import-", name.to_string_lossy());
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry.file_name().to_string_lossy().starts_with(&prefix) {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age >= STALE_STAGING_AGE);
        if stale {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Steps 3 to 5 of [`install_new_files`], without its up-front check, so the
/// rollback can be exercised against a destination that appears after the
/// check.
#[cfg(unix)]
fn stage_and_link(installs: &[(&Path, &Path)]) -> Result<(), CredentialError> {
    stage_and_link_with(
        installs,
        |staging, destination| fs::hard_link(staging, destination),
        |destination, bytes| write_new(destination, bytes, false),
    )
}

/// [`stage_and_link`] with the linking step and the no-link fallback write
/// injected, so the fallback, and a fallback write that fails part-way, can
/// be exercised on a filesystem that does support hard links.
#[cfg(unix)]
fn stage_and_link_with(
    installs: &[(&Path, &Path)],
    link: impl Fn(&Path, &Path) -> io::Result<()>,
    fallback_write: impl Fn(&Path, &[u8]) -> Result<(), CredentialError>,
) -> Result<(), CredentialError> {
    let mut staged: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(installs.len());
    let mut linked: Vec<PathBuf> = Vec::with_capacity(installs.len());
    let result = (|| {
        for (source, destination) in installs {
            ensure_parent(destination, false)?;
            let bytes = read_bounded(source, MAX_CERTIFICATE_PEM_BYTES, "credential PEM")?;
            let staging = staging_path(destination);
            write_new(&staging, &bytes, false)?;
            staged.push((staging, bytes));
        }
        for ((_, destination), (staging, bytes)) in installs.iter().zip(&staged) {
            match link(staging, destination) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    return Err(CredentialError::AlreadyExists((*destination).to_owned()));
                }
                // No hard links here: write the destination directly, still
                // with `create_new`, so it is never overwritten.  If that
                // write created the file and then failed (a full disk during
                // `write_all` or `sync_all`), the partial file is this call's
                // and is removed, so the refusal leaves the profile unchanged.
                // `AlreadyExists` means the file is someone else's: leave it.
                Err(_) => match fallback_write(destination, bytes) {
                    Ok(()) => {}
                    Err(error @ CredentialError::AlreadyExists(_)) => return Err(error),
                    Err(error) => {
                        let _ = fs::remove_file(destination);
                        return Err(error);
                    }
                },
            }
            linked.push((*destination).to_owned());
            sync_parent(destination)?;
        }
        Ok(())
    })();
    if result.is_err() {
        for destination in &linked {
            let _ = fs::remove_file(destination);
        }
    }
    for (staging, _) in &staged {
        let _ = fs::remove_file(staging);
    }
    result
}

/// Sync the directory holding `path`, so a new link survives a crash.
#[cfg(unix)]
pub(crate) fn sync_parent(path: &Path) -> Result<(), CredentialError> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(CredentialError::Io)
}

/// A staging name beside `destination`, unique to this process and call.
#[cfg(unix)]
fn staging_path(destination: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let name = destination
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    destination.with_file_name(format!(
        ".{name}.import-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Errors returned by credential parsing/provisioning.
#[derive(Debug)]
pub enum CredentialError {
    Io(io::Error),
    /// A local credential input exceeded the parser's bounded size.
    InputTooLarge(&'static str),
    InvalidPem(String),
    NoCertificates(PathBuf),
    NoPrivateKey(PathBuf),
    AlreadyExists(PathBuf),
    /// The certificate's public key is not the configured private key's.
    KeyMismatch(String),
    /// The end-entity certificate is not parseable X.509 DER.
    CertificateUnparseable(String),
    /// The end-entity certificate is X.509 v1 or v2; the value is the
    /// version number as written (1, 2), not the encoded field.
    UnsupportedCertificateVersion(u32),
    /// The TLS provider cannot sign with the private key.
    UnsupportedPrivateKey(String),
    /// The TLS stack refused the certificate for a reason other than those
    /// above; the detail is the provider's.
    CertificateRefused(String),
    /// The end-entity certificate is past its `notAfter` on this host's
    /// clock (task row M6-C54); the value is that time as unix seconds.
    CertificateExpired {
        not_after_unix: i64,
    },
    /// The certificate has no usable `urn:agent-tunnel:device:<id>` URI SAN.
    MissingDeviceRole(String),
    /// The profile's `device_id` is not a UUID, which the relay requires.
    DeviceIdNotUuid(String),
    /// An embedding CSR request supplied an invalid device UUID.
    InvalidDeviceId,
    /// The certificate's device role SAN names another device than the
    /// profile's `device_id` (compared as UUIDs, as the relay compares them).
    DeviceIdMismatch {
        certificate: String,
        configured: String,
    },
    /// The relay authenticated the TLS connection and then refused the
    /// device session: the profile's `device_id` does not name the
    /// certificate's device, or the catalog has no active device and
    /// credential for this certificate's key (task row M6-C32).  Terminal:
    /// no retry of the same configuration and catalog can succeed.
    RelayRefusedIdentity,
    /// The relay refused this device's key proof (task row E1-06): the
    /// certificate does not chain to the relay's device authority, is not
    /// current, is not a device certificate, the key did not sign this
    /// socket's challenge, or the proof was bound to a host name the relay
    /// is not configured for.  Terminal: no retry of the same credentials
    /// and relay URL can succeed.
    RelayRefusedKeyProof,
    Tls(String),
    Provision(String),
    /// No supported hardware provider is available for the requested policy.
    HardwareUnavailable,
    /// The hardware provider reference cannot be parsed or reopened.
    HardwareInvalidReference,
    /// The hardware provider refused a create, reopen or signing operation.
    HardwareOperationFailed,
    /// The profile requires a hardware reference but contains a software key.
    HardwareRequired,
    /// A software-only profile contains an opaque hardware reference.
    HardwareDisallowed,
    /// A post-quantum renewal was replaced by a classical key.
    PqcDowngrade,
    /// A classical CSR helper was requested for a non-CloudFront profile.
    CloudfrontProfileRequired,
    UnsupportedPlatform(&'static str),
    InsecurePermissions(PathBuf),
}

impl fmt::Display for CredentialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "credential file I/O failed: {error}"),
            Self::InputTooLarge(kind) => write!(formatter, "{kind} exceeds the supported size"),
            Self::InvalidPem(error) => write!(formatter, "invalid PEM credential: {error}"),
            Self::NoCertificates(path) => {
                write!(formatter, "no certificates found in {}", path.display())
            }
            Self::NoPrivateKey(path) => {
                write!(formatter, "no private key found in {}", path.display())
            }
            Self::AlreadyExists(path) => {
                write!(formatter, "refusing to overwrite {}", path.display())
            }
            Self::KeyMismatch(error) => write!(
                formatter,
                "client certificate does not match its private key: {error}"
            ),
            Self::CertificateUnparseable(error) => write!(
                formatter,
                "client certificate is not a parseable X.509 certificate: {error}"
            ),
            Self::UnsupportedCertificateVersion(version) => write!(
                formatter,
                "client certificate is X.509 v{version}; the relay accepts only v3 \
                 certificates, which carry the device role SAN (ask the issuer to sign \
                 with extensions, for example `openssl x509 -req -extfile`)"
            ),
            Self::UnsupportedPrivateKey(error) => write!(
                formatter,
                "the private key is not a supported signing key: {error}"
            ),
            Self::CertificateRefused(error) => write!(
                formatter,
                "client certificate was refused by the TLS stack: {error}{}",
                enrol_again_advice(error)
            ),
            Self::CertificateExpired { not_after_unix } => write!(
                formatter,
                "client certificate expired at unix time {not_after_unix} on this host's \
                 clock; the relay refuses it and `connect` would exit 3 on it, so it was \
                 not imported (ask the issuer for a new certificate)"
            ),
            Self::MissingDeviceRole(error) => write!(
                formatter,
                "client certificate has no device role URI SAN \
                 urn:agent-tunnel:device:<device_id>: {error}"
            ),
            Self::DeviceIdNotUuid(device_id) => write!(
                formatter,
                "the profile's device_id {device_id:?} is not a UUID; the relay accepts \
                 only the catalog device UUID"
            ),
            Self::InvalidDeviceId => formatter.write_str("device_id must be a UUID"),
            Self::DeviceIdMismatch {
                certificate,
                configured,
            } => write!(
                formatter,
                "client certificate names device {certificate} in its role SAN but the \
                 profile's device_id is {configured}; the relay refuses a device unless \
                 they are equal"
            ),
            Self::RelayRefusedIdentity => formatter.write_str(
                "the relay refused this device's identity: check that device_id equals the \
                 certificate's urn:agent-tunnel:device SAN and that the catalog holds an \
                 active device and credential for this certificate; retrying will not help",
            ),
            Self::RelayRefusedKeyProof => formatter.write_str(
                "the relay refused this device's key proof (DEVICE_PROOF_REJECTED): check that \
                 the device certificate is current and issued by the relay's device authority, \
                 that device_id equals its urn:agent-tunnel:device SAN, and that the relay_url \
                 host is one the relay is configured for; retrying will not help",
            ),
            Self::Tls(error) => write!(
                formatter,
                "could not build strict TLS configuration: {error}{}",
                enrol_again_advice(error)
            ),
            Self::Provision(error) => {
                write!(formatter, "could not create credential request: {error}")
            }
            Self::HardwareUnavailable => {
                formatter.write_str("no supported hardware key provider is available")
            }
            Self::HardwareInvalidReference => {
                formatter.write_str("the hardware key reference is invalid")
            }
            Self::HardwareOperationFailed => {
                formatter.write_str("the hardware key operation failed")
            }
            Self::HardwareRequired => {
                formatter.write_str("the credential profile requires a hardware-backed key")
            }
            Self::HardwareDisallowed => {
                formatter.write_str("the credential profile accepts software keys only")
            }
            Self::PqcDowngrade => formatter
                .write_str("an ML-DSA-65 device credential cannot be renewed with a classical key"),
            Self::CloudfrontProfileRequired => formatter.write_str(
                "the classical credential exception requires a direct CloudFront WSS profile",
            ),
            Self::UnsupportedPlatform(message) => formatter.write_str(message),
            Self::InsecurePermissions(path) => write!(
                formatter,
                "credential directory permissions are not owner-only: {}",
                path.display()
            ),
        }
    }
}

impl Error for CredentialError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CredentialError> for io::Error {
    fn from(error: CredentialError) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, error.to_string())
    }
}

/// What to do about a credential that is not ML-DSA-65, for the messages
/// that report it. A key cannot change algorithm, so a new certificate for
/// the old key does not help: the device needs a new key as well.
fn enrol_again_advice(error: &str) -> &'static str {
    if error.contains("require ML-DSA-65") {
        ". This device's key or certificate uses an older algorithm, which a direct relay \
         connection no longer accepts, and a new certificate for the same key will not help. \
         Enrol the device again with a new key: in a new profile directory run \
         `tunnel-exit-node credentials create --config client.toml --csr-out device.csr`, \
         have the operator sign device.csr, then run `tunnel-exit-node credentials import \
         --config client.toml --certificate device-cert.pem --server-ca relay-ca.pem` and \
         start `connect` with that profile"
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ExportConfig;
    use rcgen::PublicKeyData;
    use tempfile::tempdir;
    use x509_parser::{
        certification_request::X509CertificationRequest, pem::parse_x509_pem, prelude::FromDer,
    };

    #[test]
    fn an_older_algorithm_is_reported_with_what_to_do() {
        let policy = tunnel_identity::validate_ml_dsa_65_certificate_chain(&[
            rcgen::generate_simple_self_signed(vec!["device.example.test".to_owned()])
                .expect("a classical certificate")
                .cert
                .der()
                .clone(),
        ])
        .expect_err("a classical certificate is refused")
        .to_string();
        for message in [
            CredentialError::Tls(policy.clone()).to_string(),
            CredentialError::CertificateRefused(policy.clone()).to_string(),
        ] {
            assert!(message.contains("require ML-DSA-65"), "{message}");
            assert!(message.contains("Enrol the device again"), "{message}");
            assert!(message.contains("credentials create --config"), "{message}");
        }
        // Any other TLS failure keeps its own words.
        let other = CredentialError::Tls("no certificates found".to_owned()).to_string();
        assert!(!other.contains("Enrol"), "{other}");
    }

    #[test]
    fn in_memory_device_csr_is_signed_matches_key_and_names_device() {
        let device_id = "11111111-1111-4111-8111-111111111111";
        let (private_key_pem, csr_pem) =
            generate_device_csr(device_id).expect("generate in-memory device CSR");

        assert!(private_key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(csr_pem.contains("BEGIN CERTIFICATE REQUEST"));
        assert!(!csr_pem.contains("PRIVATE KEY"));

        let key_pair = KeyPair::from_pem(&private_key_pem).expect("parse generated private key");
        let (_, pem) = parse_x509_pem(csr_pem.as_bytes()).expect("parse CSR PEM");
        assert_eq!(pem.label, "CERTIFICATE REQUEST");
        let (_, csr) = X509CertificationRequest::from_der(&pem.contents).expect("parse CSR DER");

        assert_eq!(key_pair.algorithm(), &rcgen::PKCS_ML_DSA_65);
        // x509-parser 0.18 does not yet map the ML-DSA OID.  Verify the
        // actual PKCS#10 self-signature through the identity layer's
        // rustls/webpki AWS-LC path instead of merely comparing SPKIs.  A
        // synthetic self-signed device certificate gives the verifier the
        // same ML-DSA public key while the CSR's CertificationRequestInfo and
        // signature remain the exact bytes under test.
        let ca_key =
            KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("synthetic ML-DSA CA key");
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_certificate = ca_params
            .self_signed(&ca_key)
            .expect("synthetic ML-DSA CA certificate");
        let issuer = rcgen::Issuer::from_ca_cert_der(ca_certificate.der(), &ca_key)
            .expect("synthetic ML-DSA issuer");
        let mut certificate_params = CertificateParams::default();
        certificate_params.subject_alt_names = vec![rcgen::SanType::URI(
            format!("urn:agent-tunnel:device:{device_id}")
                .try_into()
                .expect("device URI SAN"),
        )];
        let certificate = certificate_params
            .signed_by(&key_pair, &issuer)
            .expect("synthetic ML-DSA device certificate");
        let certificate_pem = format!("{}{}", certificate.pem(), ca_certificate.pem());
        let ca_pem = ca_certificate.pem();
        let pinned = PinnedCredentials::from_pem(
            certificate_pem.as_bytes(),
            private_key_pem.as_bytes(),
            ca_pem.as_bytes(),
        )
        .expect("pin ML-DSA test identity");
        let verifier =
            tunnel_identity::KeyProofVerifier::from_ml_dsa_65_client_ca_pem(ca_pem.as_bytes())
                .expect("ML-DSA trust root");
        let chain = vec![
            CertificateDer::from(certificate.der().to_vec()),
            CertificateDer::from(ca_certificate.der().to_vec()),
        ];
        let (scheme, _) = pinned
            .direct_key_proof_signer()
            .expect("ML-DSA proof signer")
            .sign(csr.certification_request_info.raw)
            .expect("sign CSR info");
        assert_eq!(scheme, u16::from(rustls::SignatureScheme::ML_DSA_65));
        verifier
            .verify_device(
                &chain,
                scheme,
                &csr.signature_value.data,
                csr.certification_request_info.raw,
                std::time::SystemTime::now(),
            )
            .expect("ML-DSA-65 CSR signature verifies");

        assert_eq!(
            key_pair.subject_public_key_info().as_slice(),
            csr.certification_request_info.subject_pki.raw
        );
        let common_name = csr
            .certification_request_info
            .subject
            .iter_common_name()
            .next()
            .expect("CSR common name");
        assert_eq!(
            common_name.as_str().expect("common name text"),
            format!("device/{device_id}")
        );
    }

    #[test]
    fn direct_hardware_policies_never_create_a_classical_key() {
        let device_id = "11111111-1111-4111-8111-111111111111";
        let (private_key_pem, _) =
            generate_device_csr_with_policy(device_id, DeviceKeyPolicy::PreferHardware)
                .expect("prefer-hardware direct enrollment uses ML-DSA software");
        let key = KeyPair::from_pem(
            std::str::from_utf8(&private_key_pem).expect("generated key is UTF-8"),
        )
        .expect("parse generated direct key");
        assert_eq!(key.algorithm(), &rcgen::PKCS_ML_DSA_65);
        assert!(matches!(
            generate_device_csr_with_policy(device_id, DeviceKeyPolicy::RequireHardware),
            Err(CredentialError::HardwareUnavailable)
        ));
    }

    #[test]
    fn cloudfront_compatibility_request_is_explicit_p256_software() {
        let device_id = "11111111-1111-4111-8111-111111111111";
        let (private_key_pem, csr_pem) =
            generate_cloudfront_request_with_policy(device_id, DeviceKeyPolicy::Software)
                .expect("generate CloudFront compatibility CSR");
        let private_key = String::from_utf8(private_key_pem).expect("PEM");
        let key_pair = KeyPair::from_pem(&private_key).expect("P-256 key");
        assert_eq!(key_pair.algorithm(), &rcgen::PKCS_ECDSA_P256_SHA256);
        let (_, pem) = parse_x509_pem(csr_pem.as_bytes()).expect("parse CSR PEM");
        let (_, csr) = X509CertificationRequest::from_der(&pem.contents).expect("parse CSR DER");
        csr.verify_signature()
            .expect("P-256 CSR signature verifies");
        assert_eq!(
            key_pair.subject_public_key_info().as_slice(),
            csr.certification_request_info.subject_pki.raw
        );
    }

    #[test]
    #[cfg(unix)]
    fn cloudfront_file_helper_requires_a_tagged_profile() {
        let dir = tempdir().expect("temporary directory");
        let mut config = RuntimeConfig {
            device_id: "11111111-1111-4111-8111-111111111111".into(),
            ..RuntimeConfig::default()
        };
        config.credentials.client_key = dir.path().join("device-key.pem");
        let csr = dir.path().join("device.csr.pem");
        assert!(matches!(
            create_cloudfront_csr(&config, &csr),
            Err(CredentialError::CloudfrontProfileRequired)
        ));

        config.relay_url = "wss://abc.cloudfront.net/v1/tunnel/control".into();
        let output = create_csr(&config, &csr).expect("CloudFront CSR");
        assert!(!output.hardware_backed);
        let key = KeyPair::from_pem(&fs::read_to_string(output.key_path).expect("key"))
            .expect("P-256 key");
        assert_eq!(key.algorithm(), &rcgen::PKCS_ECDSA_P256_SHA256);
    }

    #[test]
    fn in_memory_device_csr_rejects_invalid_uuid_without_echoing_input() {
        let invalid = "not-a-device-id-with-secret-looking-text";
        let error = generate_device_csr(invalid).expect_err("invalid UUID");
        assert!(matches!(error, CredentialError::InvalidDeviceId));
        let message = error.to_string();
        assert_eq!(message, "device_id must be a UUID");
        assert!(!message.contains(invalid));
    }

    #[test]
    fn credential_parsers_reject_oversized_inputs_before_decoding() {
        assert!(matches!(
            private_key_from_pem(&vec![b'X'; MAX_PRIVATE_KEY_BYTES + 1]),
            Err(CredentialError::InputTooLarge("private key"))
        ));
        assert!(matches!(
            certificates_from_pem(&vec![b'X'; MAX_CERTIFICATE_PEM_BYTES + 1]),
            Err(CredentialError::InputTooLarge("certificate PEM"))
        ));
    }

    #[test]
    #[cfg(unix)]
    fn csr_creation_is_non_overwriting_and_local() {
        let dir = tempdir().expect("temporary directory");
        let mut config = RuntimeConfig::default();
        config.credentials.client_key = dir.path().join("device-key.pem");
        let csr_path = dir.path().join("device.csr.pem");
        let output = create_csr(&config, &csr_path).expect("create CSR");
        assert_eq!(output.key_path, config.credentials.client_key);
        assert!(csr_path.exists());
        assert!(create_csr(&config, &csr_path).is_err());
    }

    /// M1-05, owner-only key handling: the locally generated private key is
    /// created `0600` inside a directory created `0700`, and the CSR written
    /// beside it carries no private key.  The CSR test above only proved the
    /// files exist and are not overwritten, so a key written world-readable
    /// would have passed it.
    #[test]
    #[cfg(unix)]
    fn a_created_device_key_is_owner_only_and_absent_from_the_csr() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().expect("temporary directory");
        let mut config = RuntimeConfig::default();
        let key_dir = dir.path().join("private");
        config.credentials.client_key = key_dir.join("device-key.pem");
        let csr_path = dir.path().join("device.csr.pem");
        create_csr(&config, &csr_path).expect("create CSR");

        let key_mode = fs::metadata(&config.credentials.client_key)
            .expect("key metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600, "device key mode {key_mode:o}");
        let dir_mode = fs::metadata(&key_dir)
            .expect("key directory metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "device key directory mode {dir_mode:o}");

        let key_pem = fs::read_to_string(&config.credentials.client_key).expect("key");
        assert!(
            key_pem.contains("PRIVATE KEY"),
            "the key file holds the key"
        );
        let csr_pem = fs::read_to_string(&csr_path).expect("CSR");
        assert!(csr_pem.contains("BEGIN CERTIFICATE REQUEST"));
        assert!(
            !csr_pem.contains("PRIVATE KEY"),
            "the CSR must not carry the private key"
        );
    }

    #[test]
    #[cfg(not(unix))]
    fn provisioning_is_rejected_without_creating_files() {
        let dir = tempdir().expect("temporary directory");
        let config = RuntimeConfig::default();
        assert!(matches!(
            create_csr(&config, dir.path().join("device.csr")),
            Err(CredentialError::UnsupportedPlatform(_))
        ));
        assert!(matches!(
            import_certificate(
                &config,
                dir.path().join("cert.pem"),
                dir.path().join("ca.pem")
            ),
            Err(CredentialError::UnsupportedPlatform(_))
        ));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    /// Test-time certificate material for the M6-C25 cases.  Everything is
    /// generated per test; no key or certificate is committed.
    #[cfg(unix)]
    mod material {
        use rcgen::{CertificateParams, DnType, KeyPair, SanType};

        pub(super) const DEVICE: &str = "33333333-3333-4333-8333-333333333333";

        /// A v3 certificate for `key`, self-signed, carrying `sans`.
        pub(super) fn v3_pem(key: &KeyPair, sans: Vec<SanType>) -> String {
            let mut params = CertificateParams::default();
            params
                .distinguished_name
                .push(DnType::CommonName, format!("device/{DEVICE}"));
            params.subject_alt_names = sans;
            params.self_signed(key).expect("v3 certificate").pem()
        }

        /// A v3 device certificate for `key` valid over `[not_before,
        /// not_after]`, given as years.
        pub(super) fn v3_pem_between(key: &KeyPair, not_before: i32, not_after: i32) -> String {
            let mut params = CertificateParams::default();
            params
                .distinguished_name
                .push(DnType::CommonName, format!("device/{DEVICE}"));
            params.subject_alt_names = vec![device_san(DEVICE)];
            params.not_before = rcgen::date_time_ymd(not_before, 1, 1);
            params.not_after = rcgen::date_time_ymd(not_after, 1, 1);
            params.self_signed(key).expect("v3 certificate").pem()
        }

        pub(super) fn device_san(id: &str) -> SanType {
            SanType::URI(
                format!("urn:agent-tunnel:device:{id}")
                    .try_into()
                    .expect("URI SAN"),
            )
        }

        /// A genuine X.509 **v1** certificate for `key`: the TBSCertificate
        /// of an rcgen certificate with its `[0]` version and `[3]`
        /// extensions removed (which is exactly what v1 is), re-signed with
        /// the same P-256 key so the signature is valid.  This is the shape
        /// macOS's LibreSSL `openssl x509 -req` issues without an extensions
        /// file, which is how the m6-02 worker met the defect.
        pub(super) fn v1_pem(key: &KeyPair) -> String {
            let v3 = CertificateParams::default()
                .self_signed(key)
                .expect("template certificate");
            let (outer, _) = tlv(v3.der(), 0);
            let (tbs, after_tbs) = tlv(outer, 0);
            let (_, algorithm_end) = tlv(outer, after_tbs);
            let signature_algorithm = &outer[after_tbs..algorithm_end];
            let mut children = Vec::new();
            let mut at = 0;
            while at < tbs.len() {
                let tag = tbs[at];
                let (_, end) = tlv(tbs, at);
                if tag != 0xa0 && tag != 0xa3 {
                    children.extend_from_slice(&tbs[at..end]);
                }
                at = end;
            }
            let tbs_v1 = der(0x30, &children);
            let rng = aws_lc_rs::rand::SystemRandom::new();
            let signer = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
                &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                &key.serialize_der(),
            )
            .expect("P-256 signer");
            let signature = signer.sign(&rng, &tbs_v1).expect("sign TBS");
            let mut bit_string = vec![0];
            bit_string.extend_from_slice(signature.as_ref());
            let mut body = tbs_v1;
            body.extend_from_slice(signature_algorithm);
            body.extend_from_slice(&der(0x03, &bit_string));
            pem(&der(0x30, &body))
        }

        /// Return the content of the DER element at `at` and the offset just
        /// past it.  Test-only, for well-formed rcgen output.
        fn tlv(bytes: &[u8], at: usize) -> (&[u8], usize) {
            let first = bytes[at + 1];
            let (length, header) = if first < 0x80 {
                (usize::from(first), 2)
            } else {
                let count = usize::from(first & 0x7f);
                let length = bytes[at + 2..at + 2 + count]
                    .iter()
                    .fold(0usize, |value, byte| (value << 8) | usize::from(*byte));
                (length, 2 + count)
            };
            let start = at + header;
            (&bytes[start..start + length], start + length)
        }

        fn der(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            let length = content.len();
            if length < 0x80 {
                out.push(u8::try_from(length).expect("short length"));
            } else {
                let bytes: Vec<u8> = length
                    .to_be_bytes()
                    .into_iter()
                    .skip_while(|byte| *byte == 0)
                    .collect();
                out.push(0x80 | u8::try_from(bytes.len()).expect("length of length"));
                out.extend_from_slice(&bytes);
            }
            out.extend_from_slice(content);
            out
        }

        pub(super) fn pem(der: &[u8]) -> String {
            const ALPHABET: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut encoded = String::new();
            for chunk in der.chunks(3) {
                let block = [
                    chunk[0],
                    chunk.get(1).copied().unwrap_or(0),
                    chunk.get(2).copied().unwrap_or(0),
                ];
                let value =
                    (u32::from(block[0]) << 16) | (u32::from(block[1]) << 8) | u32::from(block[2]);
                for index in 0..4 {
                    if index <= chunk.len() {
                        let sextet = (value >> (18 - 6 * index)) & 0x3f;
                        encoded.push(char::from(ALPHABET[sextet as usize]));
                    } else {
                        encoded.push('=');
                    }
                }
            }
            let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
            for line in encoded.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(line).expect("ASCII"));
                out.push('\n');
            }
            out.push_str("-----END CERTIFICATE-----\n");
            out
        }
    }

    /// One import attempt of `certificate_pem` against a pending `key`.
    #[cfg(unix)]
    fn import_with(
        key: &rcgen::KeyPair,
        certificate_pem: &str,
    ) -> (
        Result<ImportedCredential, CredentialError>,
        tempfile::TempDir,
    ) {
        let dir = tempdir().expect("temporary directory");
        let mut config = RuntimeConfig {
            device_id: material::DEVICE.to_owned(),
            ..RuntimeConfig::default()
        };
        config.credentials.client_key = dir.path().join("device-key.pem");
        config.credentials.client_certificate = dir.path().join("installed-cert.pem");
        config.credentials.server_ca = dir.path().join("installed-ca.pem");
        fs::write(&config.credentials.client_key, key.serialize_pem()).expect("pending key");
        let source = dir.path().join("issued.pem");
        fs::write(&source, certificate_pem).expect("issued certificate");
        let ca_key = rcgen::KeyPair::generate().expect("CA key");
        let ca = dir.path().join("ca.pem");
        fs::write(&ca, material::v3_pem(&ca_key, Vec::new())).expect("CA bundle");
        (import_certificate(&config, &source, &ca), dir)
    }

    /// M6-C25: a v1 certificate whose key **matches** is refused as a v1
    /// certificate.  Before the fix it was refused as a key mismatch.
    #[test]
    #[cfg(unix)]
    fn a_v1_certificate_is_refused_for_its_version_not_as_a_key_mismatch() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("device key");
        let v1 = material::v1_pem(&key);
        // The fixture must really be v1 with this key, or the test proves
        // nothing: check both with the same parser the product uses.
        let chain = load_certificates_from(&v1);
        let (_, parsed) = x509_parser::parse_x509_certificate(chain[0].as_ref()).expect("parses");
        assert_eq!(parsed.version(), x509_parser::x509::X509Version::V1);
        assert_eq!(
            parsed.public_key().raw,
            key.subject_public_key_info().as_slice()
        );

        let (result, dir) = import_with(&key, &v1);
        let error = result.expect_err("a v1 certificate must be refused");
        assert!(
            matches!(error, CredentialError::UnsupportedCertificateVersion(1)),
            "a matching v1 certificate was classified as {error:?}"
        );
        let message = error.to_string();
        assert!(message.contains("X.509 v1"), "{message}");
        assert!(!message.contains("does not match"), "{message}");
        assert!(!dir.path().join("installed-cert.pem").exists());
    }

    #[test]
    #[cfg(unix)]
    fn a_genuine_key_mismatch_is_still_reported_as_one() {
        let key = rcgen::KeyPair::generate().expect("device key");
        let other = rcgen::KeyPair::generate().expect("other key");
        let certificate = material::v3_pem(&other, vec![material::device_san(material::DEVICE)]);
        let (result, _dir) = import_with(&key, &certificate);
        assert!(
            matches!(result, Err(CredentialError::KeyMismatch(_))),
            "{result:?}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn an_unparseable_certificate_is_not_a_key_mismatch() {
        let key = rcgen::KeyPair::generate().expect("device key");
        let garbage = material::pem(b"\x30\x03\x02\x01\x00not a certificate");
        let (result, _dir) = import_with(&key, &garbage);
        assert!(
            matches!(result, Err(CredentialError::CertificateUnparseable(_))),
            "{result:?}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn a_certificate_without_the_device_role_san_is_refused_on_import() {
        let key = rcgen::KeyPair::generate().expect("device key");
        let certificate = material::v3_pem(&key, Vec::new());
        let (result, _dir) = import_with(&key, &certificate);
        let error = result.expect_err("no device SAN");
        assert!(
            matches!(error, CredentialError::MissingDeviceRole(_)),
            "{error:?}"
        );
        assert!(error.to_string().contains("urn:agent-tunnel:device:"));
    }

    #[test]
    #[cfg(unix)]
    fn a_certificate_naming_another_device_is_refused_on_import() {
        let key = rcgen::KeyPair::generate().expect("device key");
        let other = "44444444-4444-4444-8444-444444444444";
        let certificate = material::v3_pem(&key, vec![material::device_san(other)]);
        let (result, _dir) = import_with(&key, &certificate);
        let error = result.expect_err("SAN names another device");
        assert!(
            matches!(
                &error,
                CredentialError::DeviceIdMismatch { certificate, configured }
                    if certificate == other && configured == material::DEVICE
            ),
            "{error:?}"
        );
    }

    /// M1-05, certificate-role separation on import: a relay **peer**
    /// certificate is refused even when its identifier is this device's own
    /// UUID and its key matches -- the right name in the wrong role -- and
    /// nothing is installed.  The relay would refuse it at the device
    /// listener; refusing it here tells the operator before they try.
    #[test]
    #[cfg(unix)]
    fn a_relay_peer_certificate_is_refused_on_import_even_naming_this_device() {
        let key = rcgen::KeyPair::generate().expect("device key");
        let peer_san = rcgen::SanType::URI(
            format!("urn:agent-tunnel:peer:{}", material::DEVICE)
                .try_into()
                .expect("URI SAN"),
        );
        let certificate = material::v3_pem(&key, vec![peer_san]);
        let (result, dir) = import_with(&key, &certificate);
        let error = result.expect_err("a peer-role certificate is not a device credential");
        assert!(
            matches!(&error, CredentialError::MissingDeviceRole(detail) if detail.contains("relay peer role")),
            "{error:?}"
        );
        assert!(!dir.path().join("installed-cert.pem").exists());
        assert!(!dir.path().join("installed-ca.pem").exists());
    }

    /// The relay compares device identifiers as UUIDs, so an uppercase or
    /// hyphen-less `device_id` naming the certificate's device is the same
    /// device and must import.  A byte comparison refused both.
    #[test]
    #[cfg(unix)]
    fn a_device_id_equal_as_a_uuid_imports_in_any_accepted_spelling() {
        let san = "3a3b3c3d-3e3f-4a3b-8c3d-3e3f3a3b3c3d";
        let key = rcgen::KeyPair::generate().expect("device key");
        let certificate = material::v3_pem(&key, vec![material::device_san(san)]);
        let leaf = load_certificates_from(&certificate).remove(0);
        for spelling in [
            san.to_owned(),
            san.to_uppercase(),
            san.replace('-', ""),
            san.replace('-', "").to_uppercase(),
        ] {
            // The spelling must also be one the profile validation accepts.
            let config = RuntimeConfig {
                device_id: spelling.clone(),
                ..RuntimeConfig::default()
            };
            assert!(
                config.validate().is_ok(),
                "{spelling} must be a valid device_id"
            );
            assert!(
                verify_device_role(&leaf, &spelling).is_ok(),
                "{spelling} names the certificate's device as the relay compares it"
            );
        }
        assert!(matches!(
            verify_device_role(&leaf, "not-a-uuid"),
            Err(CredentialError::DeviceIdNotUuid(_))
        ));
    }

    /// A profile directory with a pending key, an issued certificate and a
    /// CA bundle, for the M6-C54 and M6-C55 cases.
    #[cfg(unix)]
    struct ImportFixture {
        dir: tempfile::TempDir,
        config: RuntimeConfig,
        source: PathBuf,
        ca: PathBuf,
    }

    #[cfg(unix)]
    impl ImportFixture {
        fn new(key: &rcgen::KeyPair, certificate_pem: &str) -> Self {
            let dir = tempdir().expect("temporary directory");
            let mut config = RuntimeConfig {
                device_id: material::DEVICE.to_owned(),
                ..RuntimeConfig::default()
            };
            config.credentials.client_key = dir.path().join("device-key.pem");
            config.credentials.client_certificate =
                dir.path().join("credentials/installed-cert.pem");
            config.credentials.server_ca = dir.path().join("credentials/installed-ca.pem");
            fs::write(&config.credentials.client_key, key.serialize_pem()).expect("pending key");
            let source = dir.path().join("issued.pem");
            fs::write(&source, certificate_pem).expect("issued certificate");
            let ca_key = rcgen::KeyPair::generate().expect("CA key");
            let ca = dir.path().join("ca.pem");
            fs::write(&ca, material::v3_pem(&ca_key, Vec::new())).expect("CA bundle");
            Self {
                dir,
                config,
                source,
                ca,
            }
        }

        fn import(&self) -> Result<ImportedCredential, CredentialError> {
            import_certificate(&self.config, &self.source, &self.ca)
        }

        /// Every entry of the destination directory, staging files included.
        fn installed(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(self.dir.path().join("credentials"))
                .map(|entries| {
                    entries
                        .map(|entry| {
                            entry
                                .expect("directory entry")
                                .file_name()
                                .to_string_lossy()
                                .into_owned()
                        })
                        .collect()
                })
                .unwrap_or_default();
            names.sort();
            names
        }
    }

    /// M6-C55, the measured case: the server CA destination already exists
    /// (the tester had moved only the certificate aside), so the import is
    /// refused -- and it must refuse **before** writing the certificate.
    /// Before the fix the certificate was installed first, the refusal named
    /// only the CA, and the next attempt refused the certificate the failed
    /// one had written.
    #[test]
    #[cfg(unix)]
    fn a_refusal_on_the_server_ca_leaves_no_certificate_behind() {
        let key = rcgen::KeyPair::generate().expect("device key");
        let certificate = material::v3_pem(&key, vec![material::device_san(material::DEVICE)]);
        let fixture = ImportFixture::new(&key, &certificate);
        fs::create_dir_all(fixture.dir.path().join("credentials")).expect("credential dir");
        fs::write(&fixture.config.credentials.server_ca, "existing CA\n").expect("existing CA");

        let error = fixture.import().expect_err("the CA destination exists");
        assert!(
            matches!(&error, CredentialError::AlreadyExists(path)
                if path == &fixture.config.credentials.server_ca),
            "{error:?}"
        );
        assert_eq!(
            fixture.installed(),
            vec!["installed-ca.pem".to_owned()],
            "the refusal must leave the profile exactly as it was"
        );
        assert_eq!(
            fs::read_to_string(&fixture.config.credentials.server_ca).expect("CA"),
            "existing CA\n",
            "and must not touch the existing file"
        );

        // With the CA moved aside too, the same import now succeeds: nothing
        // from the refused attempt is in its way.
        fs::remove_file(&fixture.config.credentials.server_ca).expect("move CA aside");
        let imported = fixture.import().expect("a clean retry imports");
        assert_eq!(imported.certificate_count, 1);
        assert_eq!(
            fixture.installed(),
            vec![
                "installed-ca.pem".to_owned(),
                "installed-cert.pem".to_owned()
            ],
            "both files, and no staging file left behind"
        );
        assert_eq!(
            fs::read_to_string(&fixture.config.credentials.client_certificate).expect("cert"),
            certificate
        );
    }

    /// M6-C55, the other order: an existing certificate is refused and the
    /// CA is not written either.
    #[test]
    #[cfg(unix)]
    fn a_refusal_on_the_certificate_writes_no_server_ca() {
        let key = rcgen::KeyPair::generate().expect("device key");
        let certificate = material::v3_pem(&key, vec![material::device_san(material::DEVICE)]);
        let fixture = ImportFixture::new(&key, &certificate);
        fs::create_dir_all(fixture.dir.path().join("credentials")).expect("credential dir");
        fs::write(&fixture.config.credentials.client_certificate, "old\n").expect("old cert");
        let error = fixture
            .import()
            .expect_err("the certificate destination exists");
        assert!(
            matches!(&error, CredentialError::AlreadyExists(path)
                if path == &fixture.config.credentials.client_certificate),
            "{error:?}"
        );
        assert_eq!(fixture.installed(), vec!["installed-cert.pem".to_owned()]);
    }

    /// M6-C55, the install step itself: when the second link fails after
    /// the first succeeded, the first destination is removed again and no
    /// staging file survives.  The second destination is created after the
    /// existence check -- by calling the staging step directly, which is the
    /// race `link`'s no-clobber rule exists for -- so its link, and not the
    /// check, is what refuses.
    #[test]
    #[cfg(unix)]
    fn a_failed_second_link_rolls_back_the_first() {
        let dir = tempdir().expect("temporary directory");
        let first_source = dir.path().join("first-source");
        let second_source = dir.path().join("second-source");
        fs::write(&first_source, "first").expect("first source");
        fs::write(&second_source, "second").expect("second source");
        let out = dir.path().join("out");
        fs::create_dir(&out).expect("destination directory");
        let first = out.join("first");
        let second = out.join("second");
        fs::write(&second, "appeared after the check").expect("racing file");
        let error = stage_and_link(&[(&first_source, &first), (&second_source, &second)])
            .expect_err("the second link refuses to replace a file");
        assert!(
            matches!(&error, CredentialError::AlreadyExists(path) if path == &second),
            "{error:?}"
        );
        assert!(!first.exists(), "the first destination was rolled back");
        assert_eq!(
            fs::read_to_string(&second).expect("second"),
            "appeared after the check",
            "the racing file is untouched"
        );
        let mut left: Vec<String> = fs::read_dir(&out)
            .expect("destination directory")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        left.sort();
        assert_eq!(left, vec!["second".to_owned()], "no staging file survives");
    }

    /// Review of M6-C55, crash recovery: a crash between the two links leaves
    /// the certificate installed and a staging file behind.  Re-running the
    /// same import treats the byte-identical certificate as installed,
    /// installs the CA, and removes the stale staging file; a certificate
    /// that differs is still refused.
    #[test]
    #[cfg(unix)]
    fn a_rerun_after_a_crash_between_links_completes_the_import() {
        let key = rcgen::KeyPair::generate().expect("device key");
        let certificate = material::v3_pem(&key, vec![material::device_san(material::DEVICE)]);
        let fixture = ImportFixture::new(&key, &certificate);
        let credentials = fixture.dir.path().join("credentials");
        fs::create_dir_all(&credentials).expect("credential dir");
        // The crash: the certificate was linked, the CA was not, and the
        // staging file of the CA survived.
        fs::write(&fixture.config.credentials.client_certificate, &certificate)
            .expect("certificate from the crashed run");
        let stale = credentials.join(".installed-ca.pem.import-1-0");
        fs::write(&stale, "partial").expect("stale staging");
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        File::options()
            .write(true)
            .open(&stale)
            .and_then(|file| file.set_modified(old))
            .expect("age the staging file");

        fixture.import().expect("the re-run completes the import");
        assert_eq!(
            fixture.installed(),
            vec![
                "installed-ca.pem".to_owned(),
                "installed-cert.pem".to_owned()
            ],
            "the CA is installed and the stale staging file is gone"
        );

        // A certificate that differs from the one being imported is still a
        // refusal, not an overwrite.
        fs::remove_file(&fixture.config.credentials.server_ca).expect("move CA aside");
        fs::write(&fixture.config.credentials.client_certificate, "another\n").expect("other");
        assert!(matches!(
            fixture.import(),
            Err(CredentialError::AlreadyExists(path))
                if path == fixture.config.credentials.client_certificate
        ));
        assert!(!fixture.config.credentials.server_ca.exists());
    }

    /// Review of M6-C55: on a filesystem without hard links the install
    /// falls back to writing each destination with `create_new`, and still
    /// installs both files and leaves no staging file.
    #[test]
    #[cfg(unix)]
    fn without_hard_links_the_install_falls_back_to_a_no_clobber_write() {
        let dir = tempdir().expect("temporary directory");
        let first_source = dir.path().join("first-source");
        let second_source = dir.path().join("second-source");
        fs::write(&first_source, "first").expect("first source");
        fs::write(&second_source, "second").expect("second source");
        let out = dir.path().join("out");
        let first = out.join("first");
        let second = out.join("second");
        stage_and_link_with(
            &[(&first_source, &first), (&second_source, &second)],
            |_, _| Err(io::Error::from(io::ErrorKind::Unsupported)),
            |destination, bytes| write_new(destination, bytes, false),
        )
        .expect("the fallback installs both");
        assert_eq!(fs::read_to_string(&first).expect("first"), "first");
        assert_eq!(fs::read_to_string(&second).expect("second"), "second");
        let mut left: Vec<String> = fs::read_dir(&out)
            .expect("destination directory")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        left.sort();
        assert_eq!(left, vec!["first".to_owned(), "second".to_owned()]);
    }

    /// Review of M6-C55: a fallback write that creates the destination and
    /// then fails (a full disk during `write_all` or `sync_all`) leaves no
    /// partial file behind, and the first destination is rolled back too, so
    /// the refusal leaves the profile unchanged.
    #[test]
    #[cfg(unix)]
    fn a_fallback_write_that_fails_part_way_leaves_no_partial_file() {
        let dir = tempdir().expect("temporary directory");
        let first_source = dir.path().join("first-source");
        let second_source = dir.path().join("second-source");
        fs::write(&first_source, "first").expect("first source");
        fs::write(&second_source, "second").expect("second source");
        let out = dir.path().join("out");
        let first = out.join("first");
        let second = out.join("second");
        let result = stage_and_link_with(
            &[(&first_source, &first), (&second_source, &second)],
            |_, _| Err(io::Error::from(io::ErrorKind::Unsupported)),
            |destination, bytes| {
                if destination.ends_with("second") {
                    // Created, then the disk filled: half the bytes landed.
                    fs::write(destination, &bytes[..bytes.len() / 2]).expect("partial write");
                    return Err(CredentialError::Io(io::Error::other("no space left")));
                }
                write_new(destination, bytes, false)
            },
        );
        assert!(matches!(result, Err(CredentialError::Io(_))), "{result:?}");
        let left: Vec<String> = fs::read_dir(&out)
            .expect("destination directory")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert!(
            left.is_empty(),
            "no partial, installed or staging file: {left:?}"
        );
    }

    /// M6-C54: an expired certificate is refused on import, before any file
    /// is written.  Before the fix it was imported with exit 0, and the
    /// failure surfaced only at `connect`.
    #[test]
    #[cfg(unix)]
    fn an_expired_certificate_is_refused_on_import() {
        let key = rcgen::KeyPair::generate().expect("device key");
        let certificate = material::v3_pem_between(&key, 2020, 2021);
        let fixture = ImportFixture::new(&key, &certificate);
        let error = fixture.import().expect_err("an expired certificate");
        assert!(
            matches!(error, CredentialError::CertificateExpired { not_after_unix }
                if not_after_unix == 1_609_459_200),
            "{error:?}"
        );
        assert!(
            error
                .to_string()
                .contains("expired at unix time 1609459200")
        );
        assert!(fixture.installed().is_empty(), "nothing was written");
    }

    /// M6-C54: a certificate not yet valid on this host's clock is imported
    /// -- a clock behind the issuer's sees every fresh certificate this way,
    /// and `connect` retries it until it is valid -- but the import reports
    /// when it becomes valid rather than a plain success.
    #[test]
    #[cfg(unix)]
    fn a_certificate_not_yet_valid_is_imported_and_reported() {
        let key = rcgen::KeyPair::generate().expect("device key");
        let certificate = material::v3_pem_between(&key, 2090, 2091);
        let fixture = ImportFixture::new(&key, &certificate);
        let imported = fixture.import().expect("imported with a report");
        assert_eq!(imported.not_yet_valid_until, Some(3_786_912_000));
        assert!(fixture.config.credentials.client_certificate.exists());
        // And a currently valid one carries no such report.
        let key = rcgen::KeyPair::generate().expect("device key");
        let current = material::v3_pem_between(&key, 2020, 2090);
        let fixture = ImportFixture::new(&key, &current);
        assert_eq!(fixture.import().expect("valid").not_yet_valid_until, None);
    }

    #[test]
    #[cfg(unix)]
    fn a_matching_v3_device_certificate_imports() {
        let key = rcgen::KeyPair::generate().expect("device key");
        let certificate = material::v3_pem(&key, vec![material::device_san(material::DEVICE)]);
        let (result, dir) = import_with(&key, &certificate);
        let imported = result.expect("a matching certificate imports");
        assert_eq!(imported.certificate_count, 1);
        assert!(dir.path().join("installed-cert.pem").exists());
    }

    #[cfg(unix)]
    fn load_certificates_from(pem: &str) -> Vec<CertificateDer<'static>> {
        certs(&mut pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .expect("PEM certificates")
    }

    #[test]
    fn shared_trust_keeps_device_keys_independent_and_validates_every_input() {
        use std::sync::Arc;
        let key = rcgen::KeyPair::generate().expect("device key");
        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .expect("certificate")
            .pem();
        let ca: Arc<[u8]> = certificate.as_bytes().into();
        let pin = |key: &rcgen::KeyPair, trust| {
            PinnedCredentials::from_pem_with_shared_ca(
                certificate.as_bytes(),
                key.serialize_pem().into_bytes(),
                trust,
            )
        };
        let first = pin(&key, ca.clone()).expect("first pin");
        let second = pin(&key, ca.clone()).expect("second pin");
        assert!(Arc::ptr_eq(&first.server_ca_pem, &ca));
        assert!(Arc::ptr_eq(&second.server_ca_pem, &ca));
        assert!(!Arc::ptr_eq(&first.key_pem, &second.key_pem));
        let other = rcgen::KeyPair::generate().expect("other key");
        assert!(pin(&other, ca).is_err());
        assert!(pin(&key, Arc::from([])).is_err());
        assert!(matches!(
            pin(&key, vec![0; MAX_CERTIFICATE_PEM_BYTES + 1].into()),
            Err(CredentialError::InputTooLarge("server CA PEM"))
        ));
    }

    #[test]
    fn pinned_credentials_are_used_without_reading_the_files_again() {
        let dir = tempdir().expect("temporary directory");
        let key = rcgen::KeyPair::generate().expect("key");
        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .expect("certificate")
            .pem();
        let mut credentials = CredentialConfig {
            client_certificate: dir.path().join("cert.pem"),
            client_key: dir.path().join("key.pem"),
            server_ca: dir.path().join("ca.pem"),
            key_policy: DeviceKeyPolicy::Software,
            pinned: None,
        };
        fs::write(&credentials.client_certificate, &certificate).expect("certificate");
        fs::write(&credentials.client_key, key.serialize_pem()).expect("key");
        fs::write(&credentials.server_ca, &certificate).expect("CA");
        credentials.pin().expect("pin");
        let pinned = credentials.pinned.clone().expect("pinned");
        assert!(pinned.pair_matches());
        assert!(
            !format!("{pinned:?}").contains("PRIVATE"),
            "Debug shows the key"
        );
        for path in [
            &credentials.client_certificate,
            &credentials.client_key,
            &credentials.server_ca,
        ] {
            fs::remove_file(path).expect("remove");
        }
        assert!(
            load_client_config(&credentials).is_ok(),
            "the files were read"
        );
        credentials.pinned = None;
        assert!(load_client_config(&credentials).is_err());
    }

    #[test]
    fn client_config_rejects_missing_material() {
        let dir = tempdir().expect("temporary directory");
        let credentials = CredentialConfig {
            client_certificate: dir.path().join("missing-cert.pem"),
            client_key: dir.path().join("missing-key.pem"),
            server_ca: dir.path().join("missing-ca.pem"),
            key_policy: DeviceKeyPolicy::Software,
            pinned: None,
        };
        assert!(load_client_config(&credentials).is_err());
    }

    #[test]
    fn embedding_checks_identity_and_policy_before_issuing_or_pinning() {
        assert!(matches!(
            generate_device_csr_with_policy("invalid", DeviceKeyPolicy::RequireHardware),
            Err(CredentialError::InvalidDeviceId)
        ));
        let device = uuid::Uuid::new_v4().to_string();
        let (key, _) =
            generate_device_csr_with_policy(&device, DeviceKeyPolicy::Software).expect("CSR");
        assert!(matches!(
            PinnedCredentials::from_device_key(&[], key, &[], DeviceKeyPolicy::RequireHardware),
            Err(CredentialError::HardwareRequired)
        ));
    }

    #[test]
    fn a_key_proof_mismatch_fails_before_dialing() {
        let profile = tempdir().expect("profile");
        let credentials = CredentialConfig {
            client_certificate: profile.path().join("certificate.pem"),
            client_key: profile.path().join("key.pem"),
            server_ca: profile.path().join("server-ca.pem"),
            key_policy: DeviceKeyPolicy::PreferHardware,
            pinned: None,
        };
        let key = KeyPair::generate().expect("key");
        let cert = CertificateParams::default()
            .self_signed(&key)
            .expect("certificate")
            .pem();
        fs::write(&credentials.client_certificate, &cert).expect("certificate");
        fs::write(&credentials.server_ca, cert).expect("server roots");
        fs::write(
            &credentials.client_key,
            KeyPair::generate().expect("other").serialize_pem(),
        )
        .expect("write");
        assert!(matches!(
            load_key_proof_client_config(&credentials),
            Err(CredentialError::KeyMismatch(_))
        ));
    }

    #[test]
    fn malformed_hardware_reference_cannot_be_downgraded_by_appending_pem() {
        let mut mixed = b"AGENTUPLINK-HARDWARE-P256\0\n".to_vec();
        mixed.extend_from_slice(
            rcgen::KeyPair::generate()
                .expect("key")
                .serialize_pem()
                .as_bytes(),
        );
        for policy in [
            DeviceKeyPolicy::PreferHardware,
            DeviceKeyPolicy::RequireHardware,
            DeviceKeyPolicy::Software,
        ] {
            assert!(matches!(
                signing_key_from_bytes(&mixed, policy),
                Err(CredentialError::HardwareInvalidReference)
            ));
        }
    }

    #[test]
    fn require_hardware_rejects_a_software_key_before_tls() {
        let dir = tempdir().expect("temporary directory");
        let key = rcgen::KeyPair::generate().expect("key");
        let credentials = CredentialConfig {
            client_certificate: dir.path().join("cert.pem"),
            client_key: dir.path().join("key.pem"),
            server_ca: dir.path().join("ca.pem"),
            key_policy: DeviceKeyPolicy::RequireHardware,
            pinned: None,
        };
        fs::write(&credentials.client_key, key.serialize_pem()).expect("key");
        assert!(matches!(
            PinnedCredentials::read(&credentials),
            Err(CredentialError::HardwareRequired)
        ));
    }

    #[test]
    fn default_runtime_profile_has_only_echo() {
        let config = RuntimeConfig::default();
        assert!(matches!(
            config.exports.get("echo"),
            Some(ExportConfig { .. })
        ));
        assert!(config.validate().is_ok());
    }
}
