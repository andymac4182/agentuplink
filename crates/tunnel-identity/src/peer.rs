//! TLS credentials and resolver-based configurations for relay peers.
//! Credential loading is independent of transport, enrollment and membership.

use std::{fmt, sync::Arc};

use rustls::{
    client::ResolvesClientCert,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, UnixTime},
    server::ResolvesServerCert,
    sign::{CertifiedKey, SingleCertAndKey},
};

use crate::tls::{
    SpkiSha256, TlsConfigError, TlsIdentity, disable_server_resumption, parse_certificates,
    parse_leaf_identity, parse_private_key, require_client_ca_with_provider,
    require_root_certificates, ring_provider,
};

/// Why a candidate peer identity was refused before it could be staged.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PeerIdentityError {
    /// The PEM input, key, or chain was not a usable TLS identity.
    #[error("peer identity is not a usable TLS identity: {0}")]
    Unusable(String),
    /// The private key does not match the leaf certificate's public key, or
    /// the match could not be established.
    #[error("peer identity private key does not match its certificate")]
    KeyMismatch,
    /// The configured startup identity was refused by rustls; the text is
    /// rustls' own typed error, kept in the wording relays printed before the
    /// identity became replaceable.
    #[error("rustls configuration error: {0}")]
    StartupConfiguration(String),
    /// The leaf certificate does not carry a relay peer role URI SAN.
    #[error("peer identity certificate is not a relay peer certificate")]
    NotPeerRole,
    /// The leaf certificate names a different relay node than the identity
    /// it would replace.  A rotation never changes which node this is.
    #[error("peer identity certificate names a different relay node")]
    DifferentNode,
    /// The leaf certificate drops a DNS/IP name the current identity serves,
    /// so peers dialing the approved server name would refuse it.
    #[error("peer identity certificate does not cover the current server names")]
    ServerNamesNarrowed,
    /// The identity currently served has no parseable relay peer role, so no
    /// successor can be proven to be the same node; rotation is refused.
    #[error("the served peer identity has no relay peer role, so it cannot be rotated")]
    CurrentIdentityUnverifiable,
    /// The leaf certificate does not chain to the operator-provisioned relay
    /// peer CA, or is outside its validity window, or lacks client usage.
    #[error("peer identity certificate does not verify against the peer CA: {0}")]
    Untrusted(String),
}

/// A validated peer identity that is not yet serving.
///
/// The certificate chains to the local peer CA, matches the private key and
/// names a relay peer. The live slot must still check node continuity and
/// server-name coverage. The relay must also verify signed membership.
pub struct StagedPeerIdentity {
    certified: Arc<CertifiedKey>,
    identity: TlsIdentity,
}

impl fmt::Debug for StagedPeerIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StagedPeerIdentity")
            .field("node", &self.identity.role_id())
            .field("spki_sha256", &self.identity.spki_sha256().to_hex())
            .finish_non_exhaustive()
    }
}

impl StagedPeerIdentity {
    /// Parse and validate a certificate chain and private key.
    ///
    /// The leaf must verify as a client certificate against the relay's
    /// provisioned `peer_ca_pem` trust bundle at the current time.
    pub fn from_pem(
        certificate_pem: &[u8],
        private_key_pem: &[u8],
        peer_ca_pem: &[u8],
    ) -> Result<Self, PeerIdentityError> {
        let chain = parse_certificates(certificate_pem, "peer certificate")
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        let key = parse_private_key(private_key_pem)
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        let provider = ring_provider();
        let signing_key = provider
            .key_provider
            .load_private_key(key)
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        let certified = CertifiedKey::new(chain.clone(), signing_key);
        // Strict: an "unknown" consistency result is refused as well.  A
        // staged identity that cannot prove key/certificate agreement would
        // fail at the first handshake instead of here.
        certified
            .keys_match()
            .map_err(|_| PeerIdentityError::KeyMismatch)?;
        let identity = parse_leaf_identity(&chain)
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        if !identity.role().is_peer() {
            return Err(PeerIdentityError::NotPeerRole);
        }
        verify_against_peer_ca(&chain, peer_ca_pem, &provider)?;
        Ok(Self {
            certified: Arc::new(certified),
            identity,
        })
    }

    /// The staged leaf's public SPKI digest.
    #[must_use]
    pub fn spki_sha256(&self) -> SpkiSha256 {
        self.identity.spki_sha256()
    }

    /// The staged leaf's parsed public identity.
    #[must_use]
    pub fn identity(&self) -> &TlsIdentity {
        &self.identity
    }
}

fn verify_against_peer_ca(
    chain: &[CertificateDer<'static>],
    peer_ca_pem: &[u8],
    provider: &Arc<CryptoProvider>,
) -> Result<(), PeerIdentityError> {
    let verifier = require_client_ca_with_provider(peer_ca_pem, provider.clone())
        .map_err(|error| PeerIdentityError::Untrusted(error.to_string()))?;
    let (leaf, intermediates) = chain
        .split_first()
        .ok_or_else(|| PeerIdentityError::Unusable("empty certificate chain".into()))?;
    verifier
        .verify_client_cert(leaf, intermediates, UnixTime::now())
        .map_err(|error| PeerIdentityError::Untrusted(error.to_string()))?;
    Ok(())
}

/// Credential for a TLS resolver. Startup accepts the same certificates as
/// rustls' single-certificate configuration. A replacement must instead come
/// from a [`StagedPeerIdentity`], which checks the role, key and peer CA.
pub struct PeerCredential {
    resolver: SingleCertAndKey,
    spki: SpkiSha256,
    identity: Option<TlsIdentity>,
}

impl PeerCredential {
    /// Load the initial credential, retaining the historical rustls startup
    /// diagnostics. This does not authorize a peer or approve a rotation.
    pub fn from_pem_at_startup(
        certificate_pem: &[u8],
        private_key_pem: &[u8],
    ) -> Result<Self, PeerIdentityError> {
        let chain = parse_certificates(certificate_pem, "peer certificate")
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        let key = parse_private_key(private_key_pem)
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        // The startup diagnostic keeps the wording `with_single_cert` produced
        // ("rustls configuration error: ...KeyMismatch..."), which operators
        // and the M7 deployment failure gate already match on.
        let certified = CertifiedKey::from_der(chain.clone(), key, &ring_provider())
            .map_err(|error| PeerIdentityError::StartupConfiguration(format!("{error:?}")))?;
        let leaf = chain
            .first()
            .ok_or_else(|| PeerIdentityError::Unusable("empty certificate chain".into()))?;
        let spki = crate::tls::spki_sha256_from_der(leaf.as_ref())
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        Ok(Self {
            resolver: certified.into(),
            spki,
            identity: parse_leaf_identity(&chain).ok(),
        })
    }

    /// Resolver used by both directions of a peer handshake.
    #[must_use]
    pub fn resolver(&self) -> &SingleCertAndKey {
        &self.resolver
    }

    /// Public-key pin of the served certificate.
    #[must_use]
    pub fn spki_sha256(&self) -> SpkiSha256 {
        self.spki
    }

    /// Parsed role and metadata, absent for an unparseable startup role.
    #[must_use]
    pub fn identity(&self) -> Option<&TlsIdentity> {
        self.identity.as_ref()
    }
}

impl From<StagedPeerIdentity> for PeerCredential {
    fn from(staged: StagedPeerIdentity) -> Self {
        Self {
            resolver: staged.certified.into(),
            spki: staged.identity.spki_sha256(),
            identity: Some(staged.identity),
        }
    }
}

/// Build a TLS 1.3 peer server using the caller's live certificate resolver.
/// Every new handshake requires client verification against the peer CA.
pub fn server_config(
    peer_ca_pem: &[u8],
    resolver: Arc<dyn ResolvesServerCert>,
) -> Result<Arc<rustls::ServerConfig>, TlsConfigError> {
    let provider = ring_provider();
    let mut config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Rustls)?
        .with_client_cert_verifier(require_client_ca_with_provider(peer_ca_pem, provider)?)
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h3".to_vec()];
    disable_server_resumption(&mut config);
    Ok(Arc::new(config))
}

/// Build the matching peer client. Each new handshake uses the live resolver.
pub fn client_config(
    server_ca_pem: &[u8],
    resolver: Arc<dyn ResolvesClientCert>,
) -> Result<Arc<rustls::ClientConfig>, TlsConfigError> {
    let roots = require_root_certificates(server_ca_pem)?;
    let mut config = rustls::ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Rustls)?
        .with_root_certificates(roots)
        .with_client_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}
