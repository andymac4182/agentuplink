//! Redis-roster-backed exact peer certificate trust for the opt-in self-signed
//! peer mode.
//!
//! Each roster snapshot is bounded and replaces the prior snapshot as a unit.
//! A TLS handshake must present an exact DER leaf from that snapshot, match its
//! SPKI pin and node URI SAN, pass webpki name/usage/signature validation, and
//! finish before that roster entry's lease expiry. Resumption is disabled by
//! the peer TLS configuration so every connection performs these checks.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use arc_swap::ArcSwap;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::{
        WebPkiClientVerifier,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
};
use tunnel_identity::{
    CertificateRole, SpkiSha256, TlsIdentity, leaf_identity_from_der, spki_sha256_from_der,
    validate_ml_dsa_65_certificate_chain,
};

/// Maximum number of simultaneously approved peer leaves in this mode.
pub const MAX_APPROVED_PEER_CERTIFICATES: usize = 512;
/// Maximum DER size accepted for one peer leaf certificate.
pub const MAX_APPROVED_PEER_CERTIFICATE_BYTES: usize = 16 * 1024;

/// An exact peer leaf approved by the current Redis roster snapshot.
#[derive(Clone)]
pub struct ApprovedPeerCertificate {
    node_id: String,
    certificate_der: Arc<[u8]>,
    spki_sha256: SpkiSha256,
    expires_at_millis: i64,
    identity: TlsIdentity,
}

impl fmt::Debug for ApprovedPeerCertificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApprovedPeerCertificate")
            .field("node_id", &self.node_id)
            .field("spki_sha256", &self.spki_sha256.to_hex())
            .field("expires_at_millis", &self.expires_at_millis)
            .finish_non_exhaustive()
    }
}

impl ApprovedPeerCertificate {
    /// Validate one roster leaf and the catalog's exact SPKI pin.
    ///
    /// `expires_at_millis` is the authoritative peer lease deadline. It is
    /// checked on every handshake, independently of the certificate's own
    /// lifetime, so a missed roster refresh cannot extend trust.
    pub fn new(
        node_id: impl Into<String>,
        certificate_der: Vec<u8>,
        spki_sha256: SpkiSha256,
        expires_at_millis: i64,
    ) -> Result<Self, PeerTrustError> {
        let node_id = node_id.into();
        if !valid_node_id(&node_id)
            || certificate_der.is_empty()
            || certificate_der.len() > MAX_APPROVED_PEER_CERTIFICATE_BYTES
            || expires_at_millis <= 0
        {
            return Err(PeerTrustError::InvalidPeerCertificate);
        }
        let identity = leaf_identity_from_der(&certificate_der)
            .map_err(|_| PeerTrustError::InvalidPeerCertificate)?;
        validate_ml_dsa_65_certificate_chain(&[CertificateDer::from(certificate_der.as_slice())])
            .map_err(|_| PeerTrustError::InvalidPeerCertificate)?;
        if !matches!(identity.role(), CertificateRole::Peer { .. })
            || identity.role_id() != node_id
            || identity.spki_sha256() != spki_sha256
            || spki_sha256_from_der(&certificate_der)
                .map_err(|_| PeerTrustError::InvalidPeerCertificate)?
                != spki_sha256
        {
            return Err(PeerTrustError::InvalidPeerCertificate);
        }
        Ok(Self {
            node_id,
            certificate_der: Arc::from(certificate_der),
            spki_sha256,
            expires_at_millis,
            identity,
        })
    }

    /// The node ID proven by the peer role URI SAN.
    #[must_use]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// The exact DER leaf approved by the roster.
    #[must_use]
    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    /// The SPKI pin recomputed from the approved DER leaf.
    #[must_use]
    pub fn spki_sha256(&self) -> SpkiSha256 {
        self.spki_sha256
    }

    /// The Redis owner lease deadline carried by this snapshot.
    #[must_use]
    pub fn expires_at_millis(&self) -> i64 {
        self.expires_at_millis
    }
}

#[derive(Debug)]
struct PeerTrustSnapshot {
    by_pin: BTreeMap<SpkiSha256, TrustedPeer>,
    server_verifier: Option<Arc<WebPkiServerVerifier>>,
    client_verifier: Option<Arc<dyn ClientCertVerifier>>,
}

#[derive(Debug)]
struct TrustedPeer {
    approved: ApprovedPeerCertificate,
    lease_deadline: Instant,
}

impl PeerTrustSnapshot {
    fn empty() -> Self {
        Self {
            by_pin: BTreeMap::new(),
            server_verifier: None,
            client_verifier: None,
        }
    }
}

/// A live, bounded set of exact peer leaves supplied by an authoritative
/// roster. Updates atomically replace the full set; old records retain only
/// their original lease expiry and are never silently extended.
pub struct PeerTrust {
    max_peers: usize,
    snapshot: ArcSwap<PeerTrustSnapshot>,
}

impl fmt::Debug for PeerTrust {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PeerTrust")
            .field("max_peers", &self.max_peers)
            .field("approved_peers", &self.snapshot.load().by_pin.len())
            .finish_non_exhaustive()
    }
}

impl PeerTrust {
    /// Create an empty, deny-all trust set with a fixed entry bound.
    pub fn new(max_peers: usize) -> Result<Arc<Self>, PeerTrustError> {
        if max_peers == 0 || max_peers > MAX_APPROVED_PEER_CERTIFICATES {
            return Err(PeerTrustError::InvalidCapacity);
        }
        Ok(Arc::new(Self {
            max_peers,
            snapshot: ArcSwap::from_pointee(PeerTrustSnapshot::empty()),
        }))
    }

    /// Replace the complete approved roster snapshot atomically.
    ///
    /// Duplicate node IDs or pins, expired leases, malformed certificates,
    /// or an over-bound roster reject the update without changing the
    /// currently published snapshot. Every existing record still expires at
    /// its original `expires_at_millis` if refresh stops.
    pub fn replace_approved(
        &self,
        approved: impl IntoIterator<Item = ApprovedPeerCertificate>,
    ) -> Result<(), PeerTrustError> {
        let mut by_pin = BTreeMap::new();
        let mut node_ids = BTreeSet::new();
        let mut certificate_der = BTreeSet::new();
        for peer in approved {
            if by_pin.len() >= self.max_peers {
                return Err(PeerTrustError::TooManyPeers);
            }
            let remaining_millis = peer
                .expires_at_millis
                .checked_sub(current_time_millis())
                .filter(|remaining| *remaining > 0)
                .ok_or(PeerTrustError::LeaseExpired)?;
            let lease_deadline = Instant::now()
                .checked_add(Duration::from_millis(
                    u64::try_from(remaining_millis).map_err(|_| PeerTrustError::LeaseExpired)?,
                ))
                .ok_or(PeerTrustError::LeaseExpired)?;
            if !node_ids.insert(peer.node_id.clone())
                || !certificate_der.insert(peer.certificate_der.to_vec())
                || by_pin.contains_key(&peer.spki_sha256)
            {
                return Err(PeerTrustError::DuplicatePeer);
            }
            let pin = peer.spki_sha256;
            by_pin.insert(
                pin,
                TrustedPeer {
                    approved: peer,
                    lease_deadline,
                },
            );
        }

        let (server_verifier, client_verifier) = if by_pin.is_empty() {
            (None, None)
        } else {
            let mut roots = rustls::RootCertStore::empty();
            for peer in by_pin.values() {
                roots
                    .add(CertificateDer::from(peer.approved.certificate_der.to_vec()))
                    .map_err(|_| PeerTrustError::InvalidPeerCertificate)?;
            }
            let roots = Arc::new(roots);
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let server = WebPkiServerVerifier::builder_with_provider(
                Arc::clone(&roots),
                Arc::clone(&provider),
            )
            .build()
            .map_err(|_| PeerTrustError::VerifierUnavailable)?;
            let client = WebPkiClientVerifier::builder_with_provider(roots, provider)
                .build()
                .map_err(|_| PeerTrustError::VerifierUnavailable)?;
            (Some(server), Some(client))
        };

        self.snapshot.store(Arc::new(PeerTrustSnapshot {
            by_pin,
            server_verifier,
            client_verifier,
        }));
        Ok(())
    }

    /// A dynamic verifier for server certificates on peer client connections.
    #[must_use]
    pub(crate) fn server_cert_verifier(self: &Arc<Self>) -> Arc<dyn ServerCertVerifier> {
        Arc::new(DynamicServerCertVerifier {
            trust: self.clone(),
        })
    }

    /// A dynamic, mandatory client verifier for peer server connections.
    #[must_use]
    pub(crate) fn client_cert_verifier(self: &Arc<Self>) -> Arc<dyn ClientCertVerifier> {
        Arc::new(DynamicClientCertVerifier {
            trust: self.clone(),
            empty_root_hints: Vec::new(),
        })
    }

    fn approved(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<Arc<PeerTrustSnapshot>, Error> {
        if !intermediates.is_empty() {
            return Err(untrusted_certificate());
        }
        let snapshot = self.snapshot.load_full();
        let pin = spki_sha256_from_der(end_entity.as_ref())
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let peer = snapshot
            .by_pin
            .get(&pin)
            .ok_or_else(untrusted_certificate)?;
        if peer.approved.certificate_der.as_ref() != end_entity.as_ref()
            || peer.approved.identity.role_id() != peer.approved.node_id
            || peer.approved.identity.spki_sha256() != pin
        {
            return Err(untrusted_certificate());
        }
        if peer.lease_deadline <= Instant::now()
            || peer.approved.expires_at_millis <= current_time_millis()
            || peer.approved.expires_at_millis
                <= i64::try_from(now.as_secs())
                    .unwrap_or(i64::MAX)
                    .saturating_mul(1_000)
        {
            return Err(Error::InvalidCertificate(CertificateError::Expired));
        }
        Ok(snapshot)
    }
}

/// Failures while validating or publishing an authoritative peer roster.
#[derive(Debug, thiserror::Error)]
pub enum PeerTrustError {
    /// Capacity is zero or exceeds the implementation's hard bound.
    #[error("peer trust capacity is outside the allowed bound")]
    InvalidCapacity,
    /// The roster leaf, role SAN, or supplied SPKI pin is invalid.
    #[error("approved peer certificate is invalid")]
    InvalidPeerCertificate,
    /// The complete roster exceeds the configured trust-set bound.
    #[error("approved peer roster exceeds its configured bound")]
    TooManyPeers,
    /// A node ID, exact certificate or pin appears more than once.
    #[error("approved peer roster contains duplicate identities")]
    DuplicatePeer,
    /// The Redis lease in a roster record is already expired.
    #[error("approved peer lease is expired")]
    LeaseExpired,
    /// Rustls could not build its standards-based verifier from the snapshot.
    #[error("peer certificate verifier could not be built")]
    VerifierUnavailable,
}

#[derive(Debug)]
struct DynamicServerCertVerifier {
    trust: Arc<PeerTrust>,
}

impl ServerCertVerifier for DynamicServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let snapshot = self.trust.approved(end_entity, intermediates, now)?;
        let verifier = snapshot
            .server_verifier
            .as_ref()
            .ok_or_else(untrusted_certificate)?;
        verifier.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let snapshot = self.trust.approved(cert, &[], UnixTime::now())?;
        snapshot
            .server_verifier
            .as_ref()
            .ok_or_else(untrusted_certificate)?
            .verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let snapshot = self.trust.approved(cert, &[], UnixTime::now())?;
        snapshot
            .server_verifier
            .as_ref()
            .ok_or_else(untrusted_certificate)?
            .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.trust
            .snapshot
            .load_full()
            .server_verifier
            .as_ref()
            .map_or_else(default_supported_verify_schemes, |verifier| {
                verifier.supported_verify_schemes()
            })
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        None
    }
}

#[derive(Debug)]
struct DynamicClientCertVerifier {
    trust: Arc<PeerTrust>,
    empty_root_hints: Vec<DistinguishedName>,
}

impl ClientCertVerifier for DynamicClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.empty_root_hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let snapshot = self.trust.approved(end_entity, intermediates, now)?;
        snapshot
            .client_verifier
            .as_ref()
            .ok_or_else(untrusted_certificate)?
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let snapshot = self.trust.approved(cert, &[], UnixTime::now())?;
        snapshot
            .client_verifier
            .as_ref()
            .ok_or_else(untrusted_certificate)?
            .verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let snapshot = self.trust.approved(cert, &[], UnixTime::now())?;
        snapshot
            .client_verifier
            .as_ref()
            .ok_or_else(untrusted_certificate)?
            .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.trust
            .snapshot
            .load_full()
            .client_verifier
            .as_ref()
            .map_or_else(default_supported_verify_schemes, |verifier| {
                verifier.supported_verify_schemes()
            })
    }
}

fn untrusted_certificate() -> Error {
    Error::InvalidCertificate(CertificateError::UnknownIssuer)
}

fn default_supported_verify_schemes() -> Vec<SignatureScheme> {
    rustls::crypto::aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .supported_schemes()
}

fn current_time_millis() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_millis(),
    )
    .unwrap_or(i64::MAX)
}

fn valid_node_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RotatingPeerIdentity;
    use rustls::pki_types::ServerName;

    fn make_identity(node: &str, name: &str) -> Arc<RotatingPeerIdentity> {
        RotatingPeerIdentity::from_self_signed_peer(
            node,
            [name.to_owned()],
            Duration::from_secs(24 * 60 * 60),
        )
        .expect("self-signed peer identity")
    }

    fn approved(
        identity: &RotatingPeerIdentity,
        node: &str,
        lease_millis: i64,
    ) -> ApprovedPeerCertificate {
        ApprovedPeerCertificate::new(
            node,
            identity.current_certificate_der(),
            identity.current_spki(),
            lease_millis,
        )
        .expect("approved exact peer certificate")
    }

    #[test]
    fn dynamic_server_verifier_requires_the_exact_roster_leaf_and_dns_name() {
        let server = make_identity("server-a", "server-a.test");
        let trust = PeerTrust::new(2).expect("bounded trust");
        trust
            .replace_approved([approved(
                &server,
                "server-a",
                current_time_millis().saturating_add(60_000),
            )])
            .expect("publish peer leaf");
        let verifier = trust.server_cert_verifier();
        let cert = CertificateDer::from(server.current_certificate_der());
        let good_name = ServerName::try_from("server-a.test").expect("DNS server name");
        assert!(
            verifier
                .verify_server_cert(&cert, &[], &good_name, &[], UnixTime::now())
                .is_ok()
        );
        let wrong_name = ServerName::try_from("other.test").expect("DNS server name");
        assert!(
            verifier
                .verify_server_cert(&cert, &[], &wrong_name, &[], UnixTime::now())
                .is_err()
        );

        let attacker = make_identity("server-a", "server-a.test");
        let forged = CertificateDer::from(attacker.current_certificate_der());
        assert!(
            verifier
                .verify_server_cert(&forged, &[], &good_name, &[], UnixTime::now())
                .is_err()
        );
    }

    #[test]
    fn expired_lease_and_removed_roster_entry_fail_closed() {
        let client = make_identity("client-a", "client-a.test");
        let trust = PeerTrust::new(2).expect("bounded trust");
        trust
            .replace_approved([approved(
                &client,
                "client-a",
                current_time_millis().saturating_add(30),
            )])
            .expect("publish peer leaf");
        let verifier = trust.client_cert_verifier();
        let cert = CertificateDer::from(client.current_certificate_der());
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while current_time_millis() < client_lease(&trust) && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert!(
            verifier
                .verify_client_cert(&cert, &[], UnixTime::now())
                .is_err()
        );

        trust.replace_approved([]).expect("withdraw all peers");
        assert!(
            verifier
                .verify_client_cert(&cert, &[], UnixTime::now())
                .is_err()
        );
    }

    fn client_lease(trust: &PeerTrust) -> i64 {
        trust
            .snapshot
            .load()
            .by_pin
            .values()
            .next()
            .map_or(0, |peer| peer.approved.expires_at_millis())
    }

    #[tokio::test]
    async fn self_signed_peer_handshake_requires_both_certificates_and_ip_san() {
        let server = make_identity("server-ip", "127.0.0.1");
        let client = make_identity("client-ip", "127.0.0.2");
        let server_trust = PeerTrust::new(2).expect("bounded trust");
        server_trust
            .replace_approved([approved(
                &client,
                "client-ip",
                current_time_millis().saturating_add(60_000),
            )])
            .expect("approve client leaf");
        let client_trust = PeerTrust::new(2).expect("bounded trust");
        client_trust
            .replace_approved([approved(
                &server,
                "server-ip",
                current_time_millis().saturating_add(60_000),
            )])
            .expect("approve server leaf");

        let server_config = Arc::new(
            server
                .tcp_server_config_with_peer_trust(&server_trust)
                .expect("peer server TLS config"),
        );
        let client_config = Arc::new(
            client
                .tcp_client_config_with_peer_trust(&client_trust)
                .expect("peer client TLS config"),
        );
        assert_eq!(server_config.alpn_protocols, [b"h2".to_vec()]);
        assert_eq!(client_config.alpn_protocols, [b"h2".to_vec()]);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let address = listener.local_addr().expect("loopback address");
        let server_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept client");
            let accepted = tokio_rustls::TlsAcceptor::from(server_config)
                .accept(socket)
                .await
                .expect("mutual TLS server handshake");
            assert_eq!(accepted.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
            assert!(
                accepted
                    .get_ref()
                    .1
                    .peer_certificates()
                    .is_some_and(|certificates| !certificates.is_empty())
            );
        });
        let socket = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect to peer");
        let server_name = ServerName::try_from("127.0.0.1")
            .expect("IP server name")
            .to_owned();
        let connected = tokio_rustls::TlsConnector::from(client_config)
            .connect(server_name, socket)
            .await
            .expect("mutual TLS client handshake validates IP SAN");
        assert_eq!(connected.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        server_task.await.expect("server task");
    }
}
