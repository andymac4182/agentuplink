//! A pinned final TLS hop that carries an independently verified viewer
//! certificate on each HTTP request.

use std::{collections::BTreeSet, sync::Arc};

use serde::Deserialize;
use tunnel_transport::{KeyProofVerifier, SpkiSha256};

use crate::OptionsError;

/// Why a protected proxy pin set is refused.
pub const PROTECTED_PROXY_PINS_REFUSAL: &str = "protected_proxy.last_hop_spki_sha256 requires one or two distinct SHA-256 pins in lower-case hex";

/// Wire representation used for `Client-Cert` and `Client-Cert-Chain`.
///
/// `cloudfront` accepts the percent escapes emitted by CloudFront's viewer
/// mTLS passthrough. `rfc9440` accepts the RFC 9440 structured-field byte
/// sequences without URL decoding.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ViewerCertificateFormat {
    /// RFC 9440 structured-field byte sequences.
    Rfc9440,
    /// RFC 9440 byte sequences with CloudFront's base64 percent escapes.
    CloudFront,
}

/// Verified policy for a protected proxy terminating before the relay.
///
/// The proxy's mutual-TLS root and SPKI pins authenticate the final network
/// hop. `viewer_ca_pem` independently verifies the per-request viewer chain.
#[derive(Clone, Debug)]
pub struct ProtectedProxyOptions {
    pub(crate) viewer: Arc<KeyProofVerifier>,
    pub(crate) pins: Arc<[SpkiSha256]>,
    pub(crate) certificate_format: ViewerCertificateFormat,
    pub(crate) key_proof: Option<crate::DeviceKeyProofConfig>,
}

impl ProtectedProxyOptions {
    /// Build a protected proxy profile from separate viewer and final-hop CA
    /// bundles, one or two distinct final-hop SPKI pins, and the viewer header
    /// encoding.
    ///
    /// The final-hop CA bundle must also be supplied to the listener's TLS
    /// server configuration. The bundles must not contain the same CA SPKI.
    ///
    /// # Errors
    /// Returns an error for invalid pins, empty or invalid CA bundles, or
    /// overlapping viewer and final-hop roots.
    pub fn new(
        viewer_ca_pem: &[u8],
        last_hop_client_ca_pem: &[u8],
        pins: Vec<SpkiSha256>,
        certificate_format: ViewerCertificateFormat,
    ) -> Result<Self, OptionsError> {
        Self::validate_pins(&pins)?;
        let viewer_roots = root_spki_set(viewer_ca_pem)?;
        let last_hop_roots = root_spki_set(last_hop_client_ca_pem)?;
        if viewer_roots
            .iter()
            .any(|root| last_hop_roots.contains(root))
        {
            return Err(OptionsError::Invalid(
                "protected proxy viewer and final-hop trust roots must not overlap",
            ));
        }
        let viewer = KeyProofVerifier::from_client_ca_pem(viewer_ca_pem)
            .map_err(|_| OptionsError::Invalid("invalid protected proxy viewer CA bundle"))?;
        Ok(Self {
            viewer: Arc::new(viewer),
            pins: pins.into(),
            certificate_format,
            key_proof: None,
        })
    }

    /// Require protocol proof of the same credential as the viewer certificate
    /// on every control, data and replacement WebSocket. Both verifiers use
    /// the supplied device roots. Only ML-DSA-65 device profiles qualify.
    ///
    /// # Errors
    /// Refuses invalid proxy trust, device authorities or proof hostnames.
    pub fn new_with_key_proof(
        viewer_ca_pem: &[u8],
        last_hop_client_ca_pem: &[u8],
        pins: Vec<SpkiSha256>,
        certificate_format: ViewerCertificateFormat,
        relay_hostnames: &[String],
    ) -> Result<Self, OptionsError> {
        let mut options = Self::new(
            viewer_ca_pem,
            last_hop_client_ca_pem,
            pins,
            certificate_format,
        )?;
        options.key_proof = Some(
            crate::DeviceKeyProofConfig::new(viewer_ca_pem, relay_hostnames).map_err(|_| {
                OptionsError::Invalid("invalid protected proxy key proof configuration")
            })?,
        );
        Ok(options)
    }

    /// One pin, or two different ones while the final-hop key is replaced.
    ///
    /// # Errors
    /// Any other number of pins, or the same one twice.
    pub fn validate_pins(pins: &[SpkiSha256]) -> Result<(), OptionsError> {
        match pins {
            [_] => Ok(()),
            [current, next] if current != next => Ok(()),
            _ => Err(OptionsError::Invalid(PROTECTED_PROXY_PINS_REFUSAL)),
        }
    }
}

fn root_spki_set(pem: &[u8]) -> Result<BTreeSet<SpkiSha256>, OptionsError> {
    let _roots = tunnel_transport::require_root_certificates(pem)
        .map_err(|_| OptionsError::Invalid("invalid protected proxy CA bundle"))?;
    let mut input = pem;
    let certificates = tunnel_transport::pem::certs(&mut input)
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|_| OptionsError::Invalid("invalid protected proxy CA bundle"))?;
    if certificates.is_empty() {
        return Err(OptionsError::Invalid("protected proxy CA bundle is empty"));
    }
    certificates
        .iter()
        .map(|certificate| {
            tunnel_transport::spki_sha256_from_der(certificate.as_ref())
                .map_err(|_| OptionsError::Invalid("invalid protected proxy CA certificate"))
        })
        .collect()
}
