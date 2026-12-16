//! Trust inputs for a CloudFront WebSocket origin. The client identity on
//! the origin TLS connection and the viewer on each HTTP request are distinct.

use std::{path::PathBuf, sync::Arc};

use serde::Deserialize;
use tunnel_transport::{KeyProofVerifier, SpkiSha256};

use crate::{ServeConfig, config::ConfigError};

/// Optional `[cloudfront]` section on a relay with a dedicated device listener.
/// The viewer CA stays in `device_tls_client_ca` for issuance and admission.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CloudFrontConfig {
    /// PEM CA bundle for CloudFront's client certificate at the origin.
    pub origin_client_ca: PathBuf,
    /// SHA-256 of the origin client leaf's DER SubjectPublicKeyInfo, in
    /// lower-case hex. A second pin permits a bounded key rotation.
    pub origin_client_spki_sha256: Vec<String>,
}

impl CloudFrontConfig {
    fn pins(&self) -> Result<Vec<SpkiSha256>, ConfigError> {
        if !(1..=2).contains(&self.origin_client_spki_sha256.len()) {
            return Err(INVALID_PINS);
        }
        let pins = self
            .origin_client_spki_sha256
            .iter()
            .map(|pin| {
                crate::startup::decode_hex_digest(pin)
                    .map(SpkiSha256::from_bytes)
                    .filter(|digest| digest.to_hex() == *pin)
                    .ok_or(INVALID_PINS)
            })
            .collect::<Result<Vec<_>, _>>()?;
        validate_pins(&pins)?;
        Ok(pins)
    }
}

const INVALID_PINS: ConfigError = ConfigError::Invalid(
    "cloudfront.origin_client_spki_sha256 requires one or two distinct SHA-256 pins in lower-case hex",
);

fn validate_pins(pins: &[SpkiSha256]) -> Result<(), ConfigError> {
    match pins {
        [_] => Ok(()),
        [current, next] if current != next => Ok(()),
        _ => Err(INVALID_PINS),
    }
}

/// Verified configuration for a WebSocket-only CloudFront origin. Library
/// callers must supply a device TLS server that requires the origin client
/// CA and advertises only HTTP/1.1. See [`crate::startup::device_listener_tls`].
#[derive(Clone, Debug)]
pub struct CloudFrontOptions {
    pub(crate) viewer: Arc<KeyProofVerifier>,
    pub(crate) pins: Arc<[SpkiSha256]>,
}

impl CloudFrontOptions {
    /// Load the device (viewer) issuer and authorize the origin key or key
    /// pair. The pinned origin proves possession during the TLS handshake.
    pub fn new(viewer_ca_pem: &[u8], pins: Vec<SpkiSha256>) -> Result<Self, ConfigError> {
        validate_pins(&pins)?;
        let verifier = KeyProofVerifier::from_client_ca_pem(viewer_ca_pem)
            .map_err(|_| ConfigError::Invalid("invalid CloudFront device viewer CA bundle"))?;
        Ok(Self {
            viewer: Arc::new(verifier),
            pins: pins.into(),
        })
    }
}

impl ServeConfig {
    /// Structural validation is deliberately file-free for `check-serve-config`.
    pub(crate) fn cloudfront_pins(&self) -> Result<Option<Vec<SpkiSha256>>, ConfigError> {
        let Some(config) = &self.cloudfront else {
            return Ok(None);
        };
        if self.embedded.is_some() || self.device_masque {
            return Err(ConfigError::Invalid(
                "[cloudfront] requires a dedicated device WebSocket listener without [embedded] or device_masque",
            ));
        }
        if config.origin_client_ca.as_os_str().is_empty()
            || config.origin_client_ca == self.device_tls_client_ca
        {
            return Err(ConfigError::Invalid(
                "cloudfront.origin_client_ca must name a separate origin client CA bundle",
            ));
        }
        config.pins().map(Some)
    }

    pub(crate) fn cloudfront_options(&self) -> Result<Option<CloudFrontOptions>, ConfigError> {
        let Some(pins) = self.cloudfront_pins()? else {
            return Ok(None);
        };
        let ca = std::fs::read(&self.device_tls_client_ca)
            .map_err(|_| ConfigError::Invalid("cannot read CloudFront device viewer CA bundle"))?;
        CloudFrontOptions::new(&ca, pins).map(Some)
    }
}
