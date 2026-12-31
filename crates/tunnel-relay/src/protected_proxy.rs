//! Operator configuration for a protected final proxy TLS hop.

use std::{collections::BTreeSet, path::PathBuf};

use serde::Deserialize;
use tunnel_relay_engine::composition::PROTECTED_PROXY_PINS_REFUSAL;
use tunnel_transport::SpkiSha256;

use crate::{ProtectedProxyOptions, ServeConfig, ViewerCertificateFormat, config::ConfigError};

/// Optional `[protected_proxy]` profile for a relay behind a trusted gateway
/// or sidecar. The last-hop CA and device/viewer CA have separate jobs.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProtectedProxyConfig {
    /// CA bundle used by the listener to authenticate the final TLS proxy hop.
    pub last_hop_client_ca: PathBuf,
    /// SHA-256 pins for the final proxy client certificate's DER SPKI.
    pub last_hop_spki_sha256: Vec<String>,
    /// Encoding used by the viewer certificate assertion headers.
    pub viewer_certificate_format: ViewerCertificateFormat,
    /// Require a protocol proof for one of these public hostnames, in
    /// addition to viewer mTLS. An explicit empty array is invalid.
    pub key_proof_relay_hostnames: Option<Vec<String>>,
}

impl ProtectedProxyConfig {
    fn pins(&self) -> Result<Vec<SpkiSha256>, ConfigError> {
        if !(1..=2).contains(&self.last_hop_spki_sha256.len()) {
            return Err(ConfigError::Invalid(PROTECTED_PROXY_PINS_REFUSAL));
        }
        let pins = self
            .last_hop_spki_sha256
            .iter()
            .map(|pin| {
                crate::startup::decode_hex_digest(pin)
                    .map(SpkiSha256::from_bytes)
                    .filter(|digest| digest.to_hex() == *pin)
                    .ok_or(ConfigError::Invalid(PROTECTED_PROXY_PINS_REFUSAL))
            })
            .collect::<Result<Vec<_>, _>>()?;
        ProtectedProxyOptions::validate_pins(&pins)
            .map_err(|_| ConfigError::Invalid(PROTECTED_PROXY_PINS_REFUSAL))?;
        Ok(pins)
    }
}

impl ServeConfig {
    /// Structural validation is file-free for `check-serve-config`.
    pub(crate) fn protected_proxy_pins(&self) -> Result<Option<Vec<SpkiSha256>>, ConfigError> {
        let Some(config) = &self.protected_proxy else {
            return Ok(None);
        };
        if self.cloudfront.is_some() {
            return Err(ConfigError::Invalid(
                "[cloudfront] and [protected_proxy] are separate device ingress profiles",
            ));
        }
        if self.embedded.is_some() || self.proxy_terminated.is_some() || self.device_masque {
            return Err(ConfigError::Invalid(
                "[protected_proxy] requires a dedicated device WebSocket listener without [embedded], [proxy_terminated] or device_masque",
            ));
        }
        if config.last_hop_client_ca.as_os_str().is_empty()
            || config.last_hop_client_ca == self.device_tls_client_ca
        {
            return Err(ConfigError::Invalid(
                "protected_proxy.last_hop_client_ca must name a separate proxy client CA bundle",
            ));
        }
        if config
            .key_proof_relay_hostnames
            .as_ref()
            .is_some_and(|names| {
                !(1..=crate::MAX_KEY_PROOF_HOSTNAMES).contains(&names.len())
                    || names.iter().any(|name| {
                        tunnel_protocol::device_proof::normalize_relay_hostname(name).is_none()
                    })
            })
        {
            return Err(ConfigError::Invalid(
                "protected_proxy.key_proof_relay_hostnames requires 1..=16 host names without ports",
            ));
        }
        config.pins().map(Some)
    }

    pub(crate) fn protected_proxy_options(
        &self,
    ) -> Result<Option<ProtectedProxyOptions>, ConfigError> {
        let Some(config) = self.protected_proxy.as_ref() else {
            return Ok(None);
        };
        let pins = self.protected_proxy_pins()?.ok_or(ConfigError::Invalid(
            "protected proxy configuration disappeared",
        ))?;
        let viewer_ca = std::fs::read(&self.device_tls_client_ca).map_err(|_| {
            ConfigError::Invalid("cannot read protected proxy device/viewer CA bundle")
        })?;
        let last_hop_ca = std::fs::read(&config.last_hop_client_ca).map_err(|_| {
            ConfigError::Invalid("cannot read protected proxy last-hop client CA bundle")
        })?;
        ensure_separate_trust_roots(&viewer_ca, &last_hop_ca)?;
        match &config.key_proof_relay_hostnames {
            Some(names) => ProtectedProxyOptions::new_with_key_proof(
                &viewer_ca,
                &last_hop_ca,
                pins,
                config.viewer_certificate_format,
                names,
            ),
            None => ProtectedProxyOptions::new(
                &viewer_ca,
                &last_hop_ca,
                pins,
                config.viewer_certificate_format,
            ),
        }
        .map(Some)
        .map_err(|_| ConfigError::Invalid("invalid protected proxy device trust or proof policy"))
    }
}

fn ensure_separate_trust_roots(viewer_ca: &[u8], last_hop_ca: &[u8]) -> Result<(), ConfigError> {
    let viewer = root_spki_set(viewer_ca)?;
    let last_hop = root_spki_set(last_hop_ca)?;
    if viewer.iter().any(|pin| last_hop.contains(pin)) {
        return Err(ConfigError::Invalid(
            "protected proxy last-hop and device/viewer trust roots must not overlap",
        ));
    }
    Ok(())
}

fn root_spki_set(pem: &[u8]) -> Result<BTreeSet<SpkiSha256>, ConfigError> {
    let mut input = pem;
    let certificates = tunnel_transport::pem::certs(&mut input)
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|_| ConfigError::Invalid("invalid protected proxy CA bundle"))?;
    if certificates.is_empty() {
        return Err(ConfigError::Invalid("protected proxy CA bundle is empty"));
    }
    certificates
        .iter()
        .map(|certificate| {
            tunnel_transport::spki_sha256_from_der(certificate.as_ref())
                .map_err(|_| ConfigError::Invalid("invalid protected proxy CA certificate"))
        })
        .collect()
}
