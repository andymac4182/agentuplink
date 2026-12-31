//! TLS credentials and resolver-based configurations for relay peers.
//! Credential loading is independent of transport, enrollment and membership.

#[cfg(feature = "peer-generation")]
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{fmt, sync::Arc};
#[cfg(feature = "peer-generation")]
use std::{net::IpAddr, time::Duration};

#[cfg(feature = "peer-generation")]
use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65,
    SanType,
};
use rustls::{
    client::ResolvesClientCert,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, UnixTime},
    server::ResolvesServerCert,
    sign::{CertifiedKey, SingleCertAndKey},
};

use crate::tls::{
    SpkiSha256, TlsConfigError, TlsIdentity, aws_lc_rs_provider, disable_server_resumption,
    hybrid_only_provider, parse_certificates, parse_leaf_identity, parse_private_key,
    require_ml_dsa_65_client_ca_with_provider, require_ml_dsa_65_root_certificates,
    validate_ml_dsa_65_certificate_chain, without_own_roots,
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
    /// The direct private-peer path requires ML-DSA-65 keys and signatures
    /// throughout the supplied certificate chain.
    #[error("peer identity certificate does not satisfy ML-DSA-65 policy: {0}")]
    CertificatePolicy(String),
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
    /// The requested self-signed peer identity is outside the bounded policy.
    #[error("self-signed peer identity request is invalid")]
    InvalidSelfSignedRequest,
}

/// A validated peer identity that is not yet serving.
///
/// The certificate and private key match, the leaf uses ML-DSA-65, and its
/// URI SAN names a relay peer. It may be operator-CA-backed or self-signed;
/// the live slot checks node continuity and server-name coverage, while the
/// transport selects the corresponding peer trust policy.
pub struct StagedPeerIdentity {
    certified: Arc<CertifiedKey>,
    identity: TlsIdentity,
    certificate_der: Vec<u8>,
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
    /// Generate a fresh self-signed ML-DSA-65 peer identity in memory.
    ///
    /// The leaf carries the exact peer node URI SAN and every supplied DNS or
    /// IP SAN. It is suitable for one bounded rotation; call this again and pass
    /// the result to `RotatingPeerIdentity::install` before the current
    /// certificate expires. The private key is never serialized.
    #[cfg(feature = "peer-generation")]
    pub fn self_signed_peer(
        node_id: impl Into<String>,
        server_names: impl IntoIterator<Item = String>,
        validity: Duration,
    ) -> Result<Self, PeerIdentityError> {
        let node_id = node_id.into();
        if !valid_peer_node_id(&node_id)
            || validity < Duration::from_secs(60)
            || validity > Duration::from_secs(365 * 24 * 60 * 60)
        {
            return Err(PeerIdentityError::InvalidSelfSignedRequest);
        }
        let server_names: Vec<String> = server_names.into_iter().collect();
        if server_names.is_empty() || server_names.len() > 32 {
            return Err(PeerIdentityError::InvalidSelfSignedRequest);
        }
        let mut unique_names = std::collections::BTreeSet::new();
        if server_names
            .iter()
            .any(|name| !unique_names.insert(name.to_ascii_lowercase()))
        {
            return Err(PeerIdentityError::InvalidSelfSignedRequest);
        }

        let now = time::OffsetDateTime::now_utc();
        let lifetime = time::Duration::seconds(
            i64::try_from(validity.as_secs())
                .map_err(|_| PeerIdentityError::InvalidSelfSignedRequest)?,
        )
        .checked_add(time::Duration::nanoseconds(i64::from(
            validity.subsec_nanos(),
        )))
        .ok_or(PeerIdentityError::InvalidSelfSignedRequest)?;
        let not_after = now
            .checked_add(lifetime)
            .ok_or(PeerIdentityError::InvalidSelfSignedRequest)?;
        let mut params = CertificateParams::new(server_names.clone())
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = not_after;
        params
            .distinguished_name
            .push(DnType::CommonName, node_id.as_str());
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:peer:{node_id}")
                .try_into()
                .map_err(|_| PeerIdentityError::InvalidSelfSignedRequest)?,
        ));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];

        let key_pair = KeyPair::generate_for(&PKCS_ML_DSA_65)
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        let certificate = params
            .self_signed(&key_pair)
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        let certificate_der = certificate.der().as_ref().to_vec();
        let chain = vec![certificate.der().clone()];
        validate_ml_dsa_65_certificate_chain(&chain)
            .map_err(|error| PeerIdentityError::CertificatePolicy(error.to_string()))?;

        let provider = aws_lc_rs_provider();
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let signing_key = provider
            .key_provider
            .load_private_key(private_key)
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        let certified = CertifiedKey::new(chain, signing_key);
        certified
            .keys_match()
            .map_err(|_| PeerIdentityError::KeyMismatch)?;
        let identity = parse_leaf_identity(&certified.cert)
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        if !identity.role().is_peer() || identity.role_id() != node_id {
            return Err(PeerIdentityError::DifferentNode);
        }
        if server_names.iter().any(|name| {
            !identity
                .subject_alt_names()
                .contains(&server_name_san(name))
        }) {
            return Err(PeerIdentityError::InvalidSelfSignedRequest);
        }
        Ok(Self {
            certified: Arc::new(certified),
            identity,
            certificate_der,
        })
    }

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
        validate_ml_dsa_65_certificate_chain(&chain)
            .map_err(|error| PeerIdentityError::CertificatePolicy(error.to_string()))?;
        let key = parse_private_key(private_key_pem)
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        let provider = aws_lc_rs_provider();
        let signing_key = provider
            .key_provider
            .load_private_key(key)
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        let mut certified = CertifiedKey::new(chain, signing_key);
        // Strict: an "unknown" consistency result is refused as well.  A
        // staged identity that cannot prove key/certificate agreement would
        // fail at the first handshake instead of here.
        certified
            .keys_match()
            .map_err(|_| PeerIdentityError::KeyMismatch)?;
        let identity = parse_leaf_identity(&certified.cert)
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        if !identity.role().is_peer() {
            return Err(PeerIdentityError::NotPeerRole);
        }
        // Only shorten the wire representation after every check has
        // seen the original chain, including the operator's CA check.
        verify_against_peer_ca(&certified.cert, peer_ca_pem, &provider)?;
        let certificate_der = certified
            .cert
            .first()
            .ok_or_else(|| PeerIdentityError::Unusable("empty certificate chain".into()))?
            .as_ref()
            .to_vec();
        certified.cert = without_own_roots(certified.cert);
        Ok(Self {
            certified: Arc::new(certified),
            identity,
            certificate_der,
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
    let verifier = require_ml_dsa_65_client_ca_with_provider(peer_ca_pem, provider.clone())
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
/// rustls' single-certificate configuration. Replacements come from a
/// [`StagedPeerIdentity`], which checks role and key consistency and may use
/// either the configured peer CA or an explicit self-signed peer identity.
pub struct PeerCredential {
    resolver: SingleCertAndKey,
    spki: SpkiSha256,
    identity: Option<TlsIdentity>,
    certificate_der: Vec<u8>,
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
        validate_ml_dsa_65_certificate_chain(&chain)
            .map_err(|error| PeerIdentityError::CertificatePolicy(error.to_string()))?;
        let key = parse_private_key(private_key_pem)
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        // The startup diagnostic keeps the wording `with_single_cert` produced
        // ("rustls configuration error: ...KeyMismatch..."), which operators
        // and the M7 deployment failure gate already match on.
        let mut certified = CertifiedKey::from_der(chain, key, &aws_lc_rs_provider())
            .map_err(|error| PeerIdentityError::StartupConfiguration(format!("{error:?}")))?;
        let leaf = certified
            .cert
            .first()
            .ok_or_else(|| PeerIdentityError::Unusable("empty certificate chain".into()))?;
        let certificate_der = leaf.as_ref().to_vec();
        let spki = crate::tls::spki_sha256_from_der(leaf.as_ref())
            .map_err(|error| PeerIdentityError::Unusable(error.to_string()))?;
        let identity = parse_leaf_identity(&certified.cert).ok();
        certified.cert = without_own_roots(certified.cert);
        Ok(Self {
            resolver: certified.into(),
            spki,
            identity,
            certificate_der,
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

    /// The exact leaf DER presented by the current resolver.
    #[must_use]
    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }
}

impl From<StagedPeerIdentity> for PeerCredential {
    fn from(staged: StagedPeerIdentity) -> Self {
        Self {
            resolver: staged.certified.into(),
            spki: staged.identity.spki_sha256(),
            identity: Some(staged.identity),
            certificate_der: staged.certificate_der,
        }
    }
}

#[cfg(feature = "peer-generation")]
fn valid_peer_node_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[cfg(feature = "peer-generation")]
fn server_name_san(value: &str) -> crate::SanName {
    let Ok(address) = value.parse::<IpAddr>() else {
        return crate::SanName::Dns(value.to_owned());
    };
    let bytes: Vec<u8> = match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    };
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    crate::SanName::Ip(encoded)
}

/// Build a TLS 1.3 peer server using the caller's live certificate resolver.
/// Every new handshake requires client verification against the peer CA.
pub fn server_config(
    peer_ca_pem: &[u8],
    resolver: Arc<dyn ResolvesServerCert>,
) -> Result<Arc<rustls::ServerConfig>, TlsConfigError> {
    let provider = hybrid_only_provider();
    let mut config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Rustls)?
        .with_client_cert_verifier(require_ml_dsa_65_client_ca_with_provider(
            peer_ca_pem,
            provider,
        )?)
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
    let roots = require_ml_dsa_65_root_certificates(server_ca_pem)?;
    let mut config = rustls::ClientConfig::builder_with_provider(hybrid_only_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Rustls)?
        .with_root_certificates(roots)
        .with_client_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Cursor, Read, Write},
        sync::Arc,
    };

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, SanType,
    };
    use rustls::{
        ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, ServerConfig,
        ServerConnection,
        client::ResolvesClientCert,
        crypto,
        pki_types::ServerName,
        server::ResolvesServerCert,
        sign::{CertifiedKey, SingleCertAndKey},
        version,
    };

    use super::*;

    struct PeerMaterial {
        certificate_pem: String,
        private_key_pem: String,
    }

    fn authority() -> (String, Issuer<'static, KeyPair>) {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("CA key");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "peer CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let certificate = params.self_signed(&key).expect("CA certificate");
        let pem = certificate.pem();
        (pem, Issuer::new(params, key))
    }

    fn peer_material(issuer: &Issuer<'_, KeyPair>, role: &str) -> PeerMaterial {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("peer key");
        let mut params = CertificateParams::new(vec!["localhost".to_owned()]).expect("peer params");
        params.distinguished_name.push(DnType::CommonName, role);
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:peer:{role}")
                .try_into()
                .expect("peer role URI"),
        ));
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let certificate = params.signed_by(&key, issuer).expect("peer certificate");
        PeerMaterial {
            certificate_pem: certificate.pem(),
            private_key_pem: key.serialize_pem(),
        }
    }

    fn certified_key(material: &PeerMaterial) -> Arc<CertifiedKey> {
        let chain = parse_certificates(material.certificate_pem.as_bytes(), "peer certificate")
            .expect("peer chain");
        let key = parse_private_key(material.private_key_pem.as_bytes()).expect("peer key");
        let provider = hybrid_only_provider();
        let signing_key = provider
            .key_provider
            .load_private_key(key)
            .expect("peer signing key");
        Arc::new(CertifiedKey::new(chain, signing_key))
    }

    fn server_resolver(material: &PeerMaterial) -> Arc<dyn ResolvesServerCert> {
        Arc::new(SingleCertAndKey::from(certified_key(material)))
    }

    fn client_resolver(material: &PeerMaterial) -> Arc<dyn ResolvesClientCert> {
        Arc::new(SingleCertAndKey::from(certified_key(material)))
    }

    fn classical_client_config(
        ca_pem: &str,
        resolver: Arc<dyn ResolvesClientCert>,
    ) -> Arc<ClientConfig> {
        let roots = crate::tls::require_root_certificates(ca_pem.as_bytes()).expect("peer CA");
        let mut provider = crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![crypto::aws_lc_rs::kx_group::X25519];
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(roots)
            .with_client_cert_resolver(resolver);
        config.alpn_protocols = vec![b"h3".to_vec()];
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_early_data = false;
        Arc::new(config)
    }

    fn run_handshake(
        server: Arc<ServerConfig>,
        client: Arc<ClientConfig>,
    ) -> Result<NamedGroup, String> {
        let server_name =
            ServerName::try_from("localhost").map_err(|error| format!("server name: {error}"))?;
        let mut client =
            ClientConnection::new(client, server_name).map_err(|error| error.to_string())?;
        let mut server = ServerConnection::new(server).map_err(|error| error.to_string())?;

        for _ in 0..32 {
            if client.wants_write() {
                let mut wire = Vec::new();
                client
                    .write_tls(&mut wire)
                    .map_err(|error| error.to_string())?;
                if !wire.is_empty() {
                    let mut cursor = Cursor::new(wire);
                    while (cursor.position() as usize) < cursor.get_ref().len() {
                        server
                            .read_tls(&mut cursor)
                            .map_err(|error| error.to_string())?;
                    }
                    server
                        .process_new_packets()
                        .map_err(|error| error.to_string())?;
                }
            }
            if server.wants_write() {
                let mut wire = Vec::new();
                server
                    .write_tls(&mut wire)
                    .map_err(|error| error.to_string())?;
                if !wire.is_empty() {
                    let mut cursor = Cursor::new(wire);
                    while (cursor.position() as usize) < cursor.get_ref().len() {
                        client
                            .read_tls(&mut cursor)
                            .map_err(|error| error.to_string())?;
                    }
                    client
                        .process_new_packets()
                        .map_err(|error| error.to_string())?;
                }
            }
            if !client.is_handshaking()
                && !server.is_handshaking()
                && !client.wants_write()
                && !server.wants_write()
            {
                break;
            }
        }
        if client.is_handshaking() || server.is_handshaking() {
            return Err("TLS handshake did not complete".to_owned());
        }
        if client.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || server.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        {
            return Err("peer handshake negotiated a non-TLS-1.3 version".to_owned());
        }

        client
            .writer()
            .write_all(b"ping")
            .map_err(|error| error.to_string())?;
        let mut wire = Vec::new();
        client
            .write_tls(&mut wire)
            .map_err(|error| error.to_string())?;
        server
            .read_tls(&mut Cursor::new(wire))
            .map_err(|error| error.to_string())?;
        server
            .process_new_packets()
            .map_err(|error| error.to_string())?;
        let mut message = [0_u8; 4];
        server
            .reader()
            .read_exact(&mut message)
            .map_err(|error| error.to_string())?;
        if &message != b"ping" {
            return Err("unexpected application message".to_owned());
        }
        server
            .negotiated_key_exchange_group()
            .map(|group| group.name())
            .ok_or_else(|| "no negotiated key exchange group".to_owned())
    }

    #[test]
    fn startup_and_staged_credentials_present_the_same_leaf_without_the_root() {
        let (ca, issuer) = authority();
        let material = peer_material(&issuer, "owner");
        let leaf = parse_certificates(material.certificate_pem.as_bytes(), "leaf").unwrap();
        let chain = material.certificate_pem + &ca;
        let key = material.private_key_pem.as_bytes();
        let first = PeerCredential::from_pem_at_startup(chain.as_bytes(), key).unwrap();
        let staged = StagedPeerIdentity::from_pem(chain.as_bytes(), key, ca.as_bytes()).unwrap();
        assert_eq!(first.spki_sha256(), staged.spki_sha256());
        for credential in [first, PeerCredential::from(staged)] {
            let offered = ResolvesClientCert::resolve(credential.resolver(), &[], &[]).unwrap();
            assert_eq!(offered.cert.len(), 1);
            assert_eq!(offered.cert, leaf);
        }
        let (other_ca, _) = authority();
        assert!(matches!(
            StagedPeerIdentity::from_pem(chain.as_bytes(), key, other_ca.as_bytes()),
            Err(PeerIdentityError::Untrusted(_))
        ));
    }

    #[test]
    fn private_h3_peer_handshake_negotiates_x25519_mlkem768() {
        let (ca_pem, issuer) = authority();
        let server_material = peer_material(&issuer, "server");
        let client_material = peer_material(&issuer, "client");
        let server = server_config(ca_pem.as_bytes(), server_resolver(&server_material))
            .expect("peer server config");
        let client = client_config(ca_pem.as_bytes(), client_resolver(&client_material))
            .expect("peer client config");

        assert_eq!(
            run_handshake(server, client).expect("hybrid peer handshake"),
            NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn private_h3_peer_refuses_a_classical_only_client() {
        let (ca_pem, issuer) = authority();
        let server_material = peer_material(&issuer, "server");
        let client_material = peer_material(&issuer, "client");
        let server = server_config(ca_pem.as_bytes(), server_resolver(&server_material))
            .expect("peer server config");
        let classical_client = classical_client_config(&ca_pem, client_resolver(&client_material));

        assert!(
            run_handshake(server, classical_client).is_err(),
            "classical-only peer must not be admitted"
        );
    }
}
