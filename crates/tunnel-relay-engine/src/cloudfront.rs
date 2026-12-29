//! What a relay behind a CloudFront WebSocket origin trusts. The client
//! identity on the origin TLS connection and the viewer on each HTTP request
//! are distinct.

use std::sync::Arc;

use tunnel_transport::{KeyProofVerifier, SpkiSha256};

use crate::OptionsError;

/// Why a set of origin pins is refused.
pub const CLOUDFRONT_PINS_REFUSAL: &str = "cloudfront.origin_client_spki_sha256 requires one or two distinct SHA-256 pins in lower-case hex";

/// Verified configuration for a WebSocket-only CloudFront origin. Library
/// callers must supply a device TLS server that requires the origin client
/// CA and advertises only HTTP/1.1. `tunnel_relay::startup::device_listener_tls`
/// builds one.
#[derive(Clone, Debug)]
pub struct CloudFrontOptions {
    pub(crate) viewer: Arc<KeyProofVerifier>,
    pub(crate) pins: Arc<[SpkiSha256]>,
}

impl CloudFrontOptions {
    /// One pin, or two different ones while a key is replaced.
    ///
    /// # Errors
    /// Any other number of pins, or the same one twice.
    pub fn validate_pins(pins: &[SpkiSha256]) -> Result<(), OptionsError> {
        match pins {
            [_] => Ok(()),
            [current, next] if current != next => Ok(()),
            _ => Err(OptionsError::Invalid(CLOUDFRONT_PINS_REFUSAL)),
        }
    }

    /// Load the device (viewer) issuer and authorize the origin key or key
    /// pair. The pinned origin proves possession during the TLS handshake.
    pub fn new(viewer_ca_pem: &[u8], pins: Vec<SpkiSha256>) -> Result<Self, OptionsError> {
        Self::validate_pins(&pins)?;
        let verifier = KeyProofVerifier::from_client_ca_pem(viewer_ca_pem)
            .map_err(|_| OptionsError::Invalid("invalid CloudFront device viewer CA bundle"))?;
        Ok(Self {
            viewer: Arc::new(verifier),
            pins: pins.into(),
        })
    }
}
