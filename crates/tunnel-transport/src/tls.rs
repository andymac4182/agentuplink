#[cfg(feature = "http3")]
use rustls::{ClientConfig, ServerConfig};
#[cfg(feature = "http3")]
use std::sync::Arc;
pub use tunnel_identity::*;

/// Build a private relay HTTP/3 server configuration with mandatory peer
/// client authentication and ALPN `h3`.
#[cfg(feature = "http3")]
pub fn load_peer_server_config_from_pem(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    peer_ca_pem: &[u8],
) -> Result<quinn::ServerConfig, TlsConfigError> {
    let tls = load_direct_device_server_config_from_pem_with_alpn(
        certificate_pem,
        private_key_pem,
        peer_ca_pem,
        &[b"h3"],
    )?;
    load_quinn_server_config(tls)
}

/// Build a private relay HTTP/3 client configuration with mandatory client
/// authentication, server trust, and ALPN `h3`.
#[cfg(feature = "http3")]
pub fn load_peer_client_config_from_pem(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    server_ca_pem: &[u8],
) -> Result<quinn::ClientConfig, TlsConfigError> {
    let tls = load_direct_device_client_config_from_pem_with_alpn(
        certificate_pem,
        private_key_pem,
        server_ca_pem,
        &[b"h3"],
    )?;
    load_quinn_client_config(tls)
}

/// Wrap a TLS server configuration for Quinn.  The supplied configuration is
/// expected to use TLS 1.3 and `max_early_data_size == 0`.
#[cfg(feature = "http3")]
pub fn load_quinn_server_config(
    tls: Arc<ServerConfig>,
) -> Result<quinn::ServerConfig, TlsConfigError> {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|error| TlsConfigError::Quic(error.to_string()))?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(crypto)))
}

/// Wrap a TLS client configuration for Quinn.  The supplied configuration
/// has early data and resumption disabled by the PEM helpers above.
#[cfg(feature = "http3")]
pub fn load_quinn_client_config(
    tls: Arc<ClientConfig>,
) -> Result<quinn::ClientConfig, TlsConfigError> {
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|error| TlsConfigError::Quic(error.to_string()))?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}
