//! Fetching the connector's configuration from its server.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use t3_connect_tunnel::{ConnectorConfiguration, ConnectorToken, ENROLL_PATH, enrollment_bearer};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

const ENROLL_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_CONFIGURATION_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub enum EnrollError {
    /// The server does not know this tunnel or this secret.  Only the server
    /// can replace the token, so T3 Code must hear about it.
    Rejected,
    /// Anything a later attempt may get past.
    Unavailable(String),
}

impl fmt::Display for EnrollError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected => formatter.write_str("the server rejected the tunnel token"),
            Self::Unavailable(detail) => formatter.write_str(detail),
        }
    }
}

impl std::error::Error for EnrollError {}

fn unavailable(what: &str, error: impl fmt::Display) -> EnrollError {
    EnrollError::Unavailable(format!("{what}: {error}"))
}

/// The server's host, and the name and port to dial.
pub(crate) fn server_address(server: &str) -> Result<(String, String, u16), EnrollError> {
    let url = Url::parse(server).map_err(|error| unavailable("server address", error))?;
    let host = url
        .host_str()
        .ok_or_else(|| EnrollError::Unavailable("the server address has no host".into()))?
        .to_owned();
    let port = url.port().unwrap_or(443);
    let authority = url
        .port()
        .map_or_else(|| host.clone(), |port| format!("{host}:{port}"));
    Ok((authority, host, port))
}

pub(crate) async fn enroll(
    token: &ConnectorToken,
    tls: Arc<rustls::ClientConfig>,
) -> Result<ConnectorConfiguration, EnrollError> {
    tokio::time::timeout(ENROLL_TIMEOUT, request(token, tls))
        .await
        .map_err(|_| EnrollError::Unavailable("the server did not answer in time".into()))?
}

async fn request(
    token: &ConnectorToken,
    tls: Arc<rustls::ClientConfig>,
) -> Result<ConnectorConfiguration, EnrollError> {
    let (authority, host, port) = server_address(&token.server)?;
    let tcp = TcpStream::connect((host.trim_matches(['[', ']']), port))
        .await
        .map_err(|error| unavailable("dial the server", error))?;
    let name = rustls::pki_types::ServerName::try_from(host.trim_matches(['[', ']']).to_owned())
        .map_err(|error| unavailable("server name", error))?;
    let stream = TlsConnector::from(tls)
        .connect(name, tcp)
        .await
        .map_err(|error| unavailable("TLS to the server", error))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|error| unavailable("HTTP to the server", error))?;
    let driver = tokio::spawn(connection);
    let bearer = enrollment_bearer(&token.secret);
    let request = Request::post(format!("{ENROLL_PATH}/{}", token.tunnel_id))
        .header(header::HOST, authority)
        .header(header::AUTHORIZATION, format!("Bearer {}", *bearer))
        .header(header::ACCEPT, "application/json")
        .body(Full::new(Bytes::new()))
        .map_err(|error| unavailable("enrollment request", error))?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|error| unavailable("enrollment request", error))?;
    let status = response.status();
    let body = Limited::new(response.into_body(), MAX_CONFIGURATION_BYTES)
        .collect()
        .await
        .map_err(|error| unavailable("enrollment response", error))?
        .to_bytes();
    driver.abort();
    match status {
        StatusCode::OK => {
            serde_json::from_slice(&body).map_err(|error| unavailable("enrollment response", error))
        }
        StatusCode::UNAUTHORIZED | StatusCode::GONE => Err(EnrollError::Rejected),
        other => Err(EnrollError::Unavailable(format!(
            "the server answered {other}"
        ))),
    }
}
