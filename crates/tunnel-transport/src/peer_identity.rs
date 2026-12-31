//! A relay's own private HTTP/3 peer identity, replaceable without a restart.
//!
//! Before task rows M8-C28/M8-C45 a relay bound exactly one peer certificate
//! for the life of its process: the QUIC server and client configurations were
//! built with `with_single_cert`/`with_client_auth_cert`, so no live peer-key
//! rotation could keep the rotating relay serving.  [`RotatingPeerIdentity`]
//! is the one mutable slot both configurations resolve through.  Installing a
//! new identity changes what **new** handshakes present; a QUIC connection
//! already established keeps the identity it negotiated, which is what lets
//! in-flight streams drain under the predecessor while the successor serves.
//!
//! The slot holds a private key in memory only.  It never serializes, logs or
//! returns key material: the `Debug` output names the generation and the
//! public SPKI digest, and every accessor returns public data.  Loading a key
//! from disk, and deciding **when** a staged identity may serve, belong to the
//! relay, which gates the switch on a verified signed membership record that
//! approves the successor's SPKI (see `docs/cluster.md`).

#[cfg(any(test, feature = "peer-generation"))]
use std::time::Duration;
use std::{fmt, sync::Arc};

use rustls::{
    SignatureScheme,
    client::ResolvesClientCert,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use tokio::sync::watch;
use tunnel_identity::peer::{self, PeerCredential};
pub use tunnel_identity::peer::{PeerIdentityError, StagedPeerIdentity};

use crate::peer_trust::PeerTrust;
use crate::tls::{SanName, SpkiSha256, TlsConfigError, TlsIdentity};
#[cfg(feature = "http3")]
use crate::tls::{load_quinn_client_config, load_quinn_server_config};

struct IdentitySlot {
    credential: PeerCredential,
    generation: u64,
}

/// The relay's current private peer identity, shared by its QUIC server and
/// client configurations.
///
/// Every new handshake resolves the certificate through this slot, so an
/// [`install`](Self::install) takes effect for the next handshake in either
/// direction and never for one already completed.
///
/// The slot is a published snapshot: the relay's rotation step is its one
/// logical writer, and every handshake -- including the synchronous rustls
/// certificate resolvers below -- samples the latest immutable
/// `IdentitySlot` without waiting for it.
pub struct RotatingPeerIdentity {
    slot: watch::Sender<Arc<IdentitySlot>>,
}

impl fmt::Debug for RotatingPeerIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let slot = self.current_slot();
        formatter
            .debug_struct("RotatingPeerIdentity")
            .field("generation", &slot.generation)
            .field("spki_sha256", &slot.credential.spki_sha256().to_hex())
            .finish_non_exhaustive()
    }
}

impl RotatingPeerIdentity {
    /// Start with `initial` as generation 1.
    #[must_use]
    pub fn new(initial: StagedPeerIdentity) -> Arc<Self> {
        Self::start(initial.into())
    }

    /// Generate a fresh self-signed ML-DSA-65 peer identity in memory.
    ///
    /// The resulting leaf names `node_id` in its peer URI SAN and every
    /// supplied DNS or IP name in its SANs. Use [`Self::current_certificate_der`]
    /// and [`Self::current_spki`] to publish the exact leaf and pin to the
    /// authoritative peer roster. A later certificate can be generated with
    /// [`StagedPeerIdentity::self_signed_peer`] and installed before this
    /// leaf expires.
    #[cfg(any(test, feature = "peer-generation"))]
    pub fn from_self_signed_peer(
        node_id: impl Into<String>,
        server_names: impl IntoIterator<Item = String>,
        validity: Duration,
    ) -> Result<Arc<Self>, PeerIdentityError> {
        StagedPeerIdentity::self_signed_peer(node_id, server_names, validity).map(Self::new)
    }

    fn start(credential: PeerCredential) -> Arc<Self> {
        Arc::new(Self {
            slot: watch::Sender::new(Arc::new(IdentitySlot {
                credential,
                generation: 1,
            })),
        })
    }

    /// Start from the relay's configured peer certificate at process start.
    ///
    /// This keeps the startup contract `with_single_cert` had: the chain is
    /// not re-verified here (peers verify it at every handshake), a key whose
    /// consistency rustls cannot establish is accepted, and a leaf whose role
    /// SAN does not parse still serves (peers refuse it at the handshake if
    /// they require the role).  Such a slot cannot be rotated.  A key that
    /// provably does not match its certificate is refused.  Successors staged later go through the strict
    /// [`StagedPeerIdentity::from_pem`].
    pub fn from_pem_at_startup(
        certificate_pem: &[u8],
        private_key_pem: &[u8],
    ) -> Result<Arc<Self>, PeerIdentityError> {
        PeerCredential::from_pem_at_startup(certificate_pem, private_key_pem).map(Self::start)
    }

    /// Validate and start from PEM files with the strict staging checks.
    pub fn from_pem(
        certificate_pem: &[u8],
        private_key_pem: &[u8],
        peer_ca_pem: &[u8],
    ) -> Result<Arc<Self>, PeerIdentityError> {
        StagedPeerIdentity::from_pem(certificate_pem, private_key_pem, peer_ca_pem).map(Self::new)
    }

    fn current_slot(&self) -> Arc<IdentitySlot> {
        self.slot.borrow().clone()
    }

    /// The SPKI digest new handshakes present.
    #[must_use]
    pub fn current_spki(&self) -> SpkiSha256 {
        self.current_slot().credential.spki_sha256()
    }

    /// Return the exact current leaf DER for authoritative roster publication.
    #[must_use]
    pub fn current_certificate_der(&self) -> Vec<u8> {
        self.current_slot().credential.certificate_der().to_vec()
    }

    /// The generation new handshakes present.  It starts at 1 and increases
    /// by one on every install.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.current_slot().generation
    }

    /// The public identity new handshakes present, when its role parsed.
    #[must_use]
    pub fn current_identity(&self) -> Option<TlsIdentity> {
        self.current_slot().credential.identity().cloned()
    }

    /// Check that `staged` may replace the current identity: same relay node,
    /// and every DNS/IP name the current certificate serves is still served.
    pub fn check_replacement(&self, staged: &StagedPeerIdentity) -> Result<(), PeerIdentityError> {
        let slot = self.current_slot();
        let current = slot
            .credential
            .identity()
            .ok_or(PeerIdentityError::CurrentIdentityUnverifiable)?;
        if staged.identity().role_id() != current.role_id() {
            return Err(PeerIdentityError::DifferentNode);
        }
        let covers = |name: &SanName| {
            !matches!(name, SanName::Dns(_) | SanName::Ip(_))
                || staged.identity().subject_alt_names().contains(name)
        };
        if !current.subject_alt_names().iter().all(covers) {
            return Err(PeerIdentityError::ServerNamesNarrowed);
        }
        Ok(())
    }

    /// Make `staged` the identity new handshakes present and return its
    /// generation.  Established connections keep what they negotiated.
    pub fn install(&self, staged: StagedPeerIdentity) -> Result<u64, PeerIdentityError> {
        self.check_replacement(&staged)?;
        let mut generation = 0;
        // Publish the successor as one new snapshot.  The generation is
        // derived from the snapshot being replaced inside the publication
        // itself, so it increases by exactly one per install.
        self.slot.send_modify(|slot| {
            generation = slot.generation.saturating_add(1);
            *slot = Arc::new(IdentitySlot {
                credential: staged.into(),
                generation,
            });
        });
        Ok(generation)
    }

    /// Build the private HTTP/3 server configuration resolving through this
    /// slot, with mandatory peer client authentication and ALPN `h3`.
    #[cfg(feature = "http3")]
    pub fn quinn_server_config(
        self: &Arc<Self>,
        peer_ca_pem: &[u8],
    ) -> Result<quinn::ServerConfig, TlsConfigError> {
        let tls = peer::server_config(peer_ca_pem, Arc::new(ServerResolver(self.clone())))?;
        load_quinn_server_config(tls)
    }

    /// Build the private HTTP/3 client configuration resolving its client
    /// certificate through this slot, with server trust and ALPN `h3`.
    #[cfg(feature = "http3")]
    pub fn quinn_client_config(
        self: &Arc<Self>,
        server_ca_pem: &[u8],
    ) -> Result<quinn::ClientConfig, TlsConfigError> {
        let tls = peer::client_config(server_ca_pem, Arc::new(ClientResolver(self.clone())))?;
        load_quinn_client_config(tls)
    }

    /// The same server requirements for a peer connection over TCP: this
    /// slot's certificate, mandatory peer client authentication, TLS 1.3 and
    /// no resumption.  The carrier that uses it chooses the ALPN.
    pub fn tcp_server_config(
        self: &Arc<Self>,
        peer_ca_pem: &[u8],
    ) -> Result<rustls::ServerConfig, TlsConfigError> {
        let tls = peer::server_config(peer_ca_pem, Arc::new(ServerResolver(self.clone())))?;
        Ok(Arc::unwrap_or_clone(tls))
    }

    /// The dialling side of [`Self::tcp_server_config`].
    pub fn tcp_client_config(
        self: &Arc<Self>,
        server_ca_pem: &[u8],
    ) -> Result<rustls::ClientConfig, TlsConfigError> {
        let tls = peer::client_config(server_ca_pem, Arc::new(ClientResolver(self.clone())))?;
        Ok(Arc::unwrap_or_clone(tls))
    }

    /// Build a TLS 1.3 HTTP/2 peer server that trusts exact, live roster
    /// certificates supplied by [`PeerTrust`]. Client authentication is
    /// mandatory, the leaf and SPKI pin must match the current roster, and
    /// resumption is disabled so lease expiry is checked on every handshake.
    pub fn tcp_server_config_with_peer_trust(
        self: &Arc<Self>,
        trust: &Arc<PeerTrust>,
    ) -> Result<rustls::ServerConfig, TlsConfigError> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(TlsConfigError::Rustls)?
            .with_client_cert_verifier(trust.client_cert_verifier())
            .with_cert_resolver(Arc::new(ServerResolver(self.clone())));
        config.alpn_protocols = vec![b"h2".to_vec()];
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.max_early_data_size = 0;
        config.send_tls13_tickets = 0;
        config.send_half_rtt_data = false;
        Ok(config)
    }

    /// Build a TLS 1.3 HTTP/2 peer client that trusts exact, live roster
    /// certificates supplied by [`PeerTrust`]. It presents this identity,
    /// disables early data and session resumption, and rechecks the roster
    /// lease for every new handshake.
    pub fn tcp_client_config_with_peer_trust(
        self: &Arc<Self>,
        trust: &Arc<PeerTrust>,
    ) -> Result<rustls::ClientConfig, TlsConfigError> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(TlsConfigError::Rustls)?
            .dangerous()
            .with_custom_certificate_verifier(trust.server_cert_verifier())
            .with_client_cert_resolver(Arc::new(ClientResolver(self.clone())));
        config.alpn_protocols = vec![b"h2".to_vec()];
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_early_data = false;
        Ok(config)
    }
}

struct ServerResolver(Arc<RotatingPeerIdentity>);

impl fmt::Debug for ServerResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("ServerResolver")
            .field(&self.0)
            .finish()
    }
}

impl ResolvesServerCert for ServerResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        ResolvesServerCert::resolve(self.0.current_slot().credential.resolver(), client_hello)
    }
}

struct ClientResolver(Arc<RotatingPeerIdentity>);

impl fmt::Debug for ClientResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("ClientResolver")
            .field(&self.0)
            .finish()
    }
}

impl ResolvesClientCert for ClientResolver {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        ResolvesClientCert::resolve(
            self.0.current_slot().credential.resolver(),
            root_hint_subjects,
            sigschemes,
        )
    }

    fn has_certs(&self) -> bool {
        true
    }
}
