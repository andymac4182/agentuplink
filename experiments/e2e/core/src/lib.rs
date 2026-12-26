//! The app's end: TLS 1.3 to a machine whose key it already knows, and HTTP/2
//! inside, over any byte stream.  The same code runs natively and in a
//! browser.  An experiment; nobody has reviewed it.

mod hybrid;
pub mod websocket;

use std::{io, sync::Arc};

use bytes::Bytes;
use h2::client::{Connection, SendRequest};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error,
    SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsConnector, client::TlsStream};

pub const ALPN: &[u8] = b"agentuplink-e2e/0";
/// What one direction may have on its way.  It has to hold a round trip.
const STREAM_WINDOW: u32 = 8 << 20;
const CONNECTION_WINDOW: u32 = 16 << 20;

/// Trusts one certificate, by its digest, and no authority.
#[derive(Debug)]
struct Pinned {
    sha256: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if hybrid::sha256(end_entity) == self.sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        None
    }
}

fn config(sha256: [u8; 32]) -> Result<ClientConfig, Error> {
    let provider = Arc::new(hybrid::provider());
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned { sha256, provider }))
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.enable_sni = false;
    Ok(config)
}

pub type Http<IO> = Connection<TlsStream<IO>, Bytes>;

/// Prove that the far end holds the key, then speak HTTP/2 with it.
pub async fn connect<IO>(io: IO, sha256: [u8; 32]) -> io::Result<(SendRequest<Bytes>, Http<IO>)>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let config = config(sha256).map_err(io::Error::other)?;
    let name = ServerName::try_from("machine.invalid").map_err(io::Error::other)?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, io)
        .await?;
    if tls.get_ref().1.alpn_protocol() != Some(ALPN) {
        return Err(io::Error::other("the machine speaks something else"));
    }
    h2::client::Builder::new()
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_send_buffer_size(1 << 20)
        .enable_push(false)
        .handshake(tls)
        .await
        .map_err(io::Error::other)
}

/// What an app pins.
pub fn fingerprint(certificate: &[u8]) -> [u8; 32] {
    hybrid::sha256(certificate)
}
