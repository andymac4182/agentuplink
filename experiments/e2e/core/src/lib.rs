//! The app's end: TLS 1.3 to a machine whose key it already knows, and HTTP/2
//! inside, over any byte stream.  The same code runs natively and in a
//! browser.  An experiment; nobody has reviewed it.

mod hybrid;
pub mod websocket;

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use bytes::Bytes;
use h2::client::{Connection, SendRequest};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error,
    SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::{TlsConnector, client::TlsStream};

pub const ALPN: &[u8] = b"agentuplink-sealed/0";
/// What one direction may have on its way.  It has to hold a round trip.
const STREAM_WINDOW: u32 = 8 << 20;
const CONNECTION_WINDOW: u32 = 16 << 20;

const EXPORTER: &[u8] = b"EXPORTER-agentuplink-sealed-app-0";

/// Trusts one key, by its digest, and no authority.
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
        let certificate = rustls::server::ParsedCertificate::try_from(end_entity)?;
        if hybrid::sha256(&certificate.subject_public_key_info()) == self.sha256 {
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

pub type Http<IO> = Connection<Welcomed<TlsStream<IO>>, Bytes>;

/// Prove that the far end holds the key, prove the app's own with what
/// `hello` makes of the bytes to sign, then speak HTTP/2.
pub async fn connect<IO, F>(
    io: IO,
    sha256: [u8; 32],
    hello: impl FnOnce(Vec<u8>) -> F,
) -> io::Result<(SendRequest<Bytes>, Http<IO>)>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = io::Result<String>>,
{
    let config = config(sha256).map_err(io::Error::other)?;
    let name = ServerName::try_from("machine.invalid").map_err(io::Error::other)?;
    let mut tls = TlsConnector::from(Arc::new(config))
        .connect(name, io)
        .await?;
    if tls.get_ref().1.alpn_protocol() != Some(ALPN) {
        return Err(io::Error::other("the machine speaks something else"));
    }
    let exported = tls
        .get_ref()
        .1
        .export_keying_material([0; 32], EXPORTER, None)
        .map_err(io::Error::other)?;
    let hello = hello([EXPORTER, b"\0", &exported].concat()).await?;
    let length = u16::try_from(hello.len()).map_err(io::Error::other)?;
    tls.write_all(&[&length.to_be_bytes(), hello.as_bytes()].concat())
        .await?;
    h2::client::Builder::new()
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_send_buffer_size(1 << 20)
        .enable_push(false)
        .handshake(Welcomed {
            io: tls,
            answer: Some(Vec::new()),
        })
        .await
        .map_err(io::Error::other)
}

/// A connection whose far end says once whether it lets the app in.
pub struct Welcomed<IO> {
    io: IO,
    answer: Option<Vec<u8>>,
}

impl<IO: AsyncRead + Unpin> AsyncRead for Welcomed<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while let Some(answer) = &mut this.answer {
            let wanted = match answer.get(..2) {
                Some(length) => 2 + usize::from(u16::from_be_bytes([length[0], length[1]])),
                None => 2,
            };
            if wanted > 2 && answer.len() == wanted {
                let said = String::from_utf8_lossy(&answer[2..]).into_owned();
                this.answer = None;
                if said != r#"{"answer":"welcome"}"# {
                    return Poll::Ready(Err(io::Error::other(said)));
                }
                break;
            }
            let mut rest = vec![0; wanted - answer.len()];
            let mut buffer = ReadBuf::new(&mut rest);
            ready!(Pin::new(&mut this.io).poll_read(cx, &mut buffer))?;
            if buffer.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            answer.extend_from_slice(buffer.filled());
        }
        Pin::new(&mut this.io).poll_read(cx, out)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Welcomed<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
