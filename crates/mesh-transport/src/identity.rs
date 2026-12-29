//! Public, verified TLS identities shared by the HTTP peer adapters.

use std::{fmt, sync::Arc};

use rustls::pki_types::CertificateDer;

/// The public certificate chain authenticated for one peer connection.
///
/// This contains only public certificate data, never a private key. The TLS
/// adapter verifies the chain with the caller's trust configuration; the
/// application still decides what peer identity the chain represents and
/// which requests it may make.
#[derive(Clone)]
pub struct PeerIdentity(Arc<[CertificateDer<'static>]>);

impl fmt::Debug for PeerIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PeerIdentity")
            .field("certificate_count", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// The TLS peer did not provide a usable certificate chain.
#[derive(Clone, Copy, Debug, Eq, thiserror::Error, PartialEq)]
pub enum PeerIdentityError {
    /// The TLS verifier reported that the peer sent no certificate.
    #[error("the peer sent no certificate")]
    Missing,
    /// The caller supplied an empty chain as verified identity data.
    #[error("the peer sent an empty certificate chain")]
    Empty,
}

impl PeerIdentity {
    /// Retain a certificate chain that the caller has already authenticated.
    ///
    /// Use this when a caller completes TLS itself. These bytes are not proof
    /// on their own; the caller must authenticate the chain before creating
    /// this value.
    pub fn try_from_verified_certificates(
        certificates: &[CertificateDer<'static>],
    ) -> Result<Self, PeerIdentityError> {
        if certificates.is_empty() {
            return Err(PeerIdentityError::Empty);
        }
        Ok(Self(Arc::from(certificates.to_vec())))
    }

    /// The certificate chain authenticated by caller TLS policy.
    #[must_use]
    pub fn certificates(&self) -> &[CertificateDer<'static>] {
        &self.0
    }

    /// The peer's leaf certificate.
    #[must_use]
    pub fn leaf(&self) -> &CertificateDer<'static> {
        &self.0[0]
    }
}
