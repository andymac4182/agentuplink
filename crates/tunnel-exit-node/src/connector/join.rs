//! Joining the relay a connector token names.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tunnel_connector::{
    ConnectorConfiguration, ConnectorToken, ENROLL_PATH, EnrollRequest, enrollment_bearer,
};
use url::Url;

use super::Rejection;

const ENROLL_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_CONFIGURATION_BYTES: usize = 64 * 1024;
const MAX_PROXY_HEAD: usize = 8 * 1024;

#[derive(Debug)]
pub(super) enum JoinError {
    /// Only a new token helps.
    Rejected(Rejection),
    /// Anything a later attempt may get past.
    Unavailable(String),
}

impl fmt::Display for JoinError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(_) => formatter.write_str("the relay rejected the connector token"),
            Self::Unavailable(detail) => formatter.write_str(detail),
        }
    }
}

impl std::error::Error for JoinError {}

fn unavailable(what: &str, error: impl fmt::Display) -> JoinError {
    JoinError::Unavailable(format!("{what}: {error}"))
}

/// The server's host, and the name and port to dial.
fn server_address(server: &str) -> Result<(String, String, u16), JoinError> {
    let url = Url::parse(server).map_err(|error| unavailable("server address", error))?;
    let host = url
        .host_str()
        .ok_or_else(|| JoinError::Unavailable("the relay address has no host".into()))?
        .to_owned();
    let port = url.port().unwrap_or(443);
    let authority = url
        .port()
        .map_or_else(|| host.clone(), |port| format!("{host}:{port}"));
    Ok((authority, host, port))
}

pub(super) async fn join(
    token: &ConnectorToken,
    csr: &str,
    tls: Arc<rustls::ClientConfig>,
    proxy: Option<(String, u16)>,
) -> Result<ConnectorConfiguration, JoinError> {
    tokio::time::timeout(ENROLL_TIMEOUT, request(token, csr, tls, proxy))
        .await
        .map_err(|_| JoinError::Unavailable("the relay did not answer in time".into()))?
}

/// A connection to `host`, through the proxy when there is one.
async fn dial(host: &str, port: u16, proxy: Option<(String, u16)>) -> Result<TcpStream, String> {
    let Some(proxy) = proxy else {
        return TcpStream::connect((host.trim_matches(['[', ']']), port))
            .await
            .map_err(|error| error.to_string());
    };
    let through = async {
        let mut stream = TcpStream::connect(proxy).await?;
        let request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        // Byte by byte, because what follows the head is TLS.
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") && head.len() < MAX_PROXY_HEAD {
            head.push(stream.read_u8().await?);
        }
        Ok::<_, std::io::Error>((stream, head))
    };
    let (stream, head) = through.await.map_err(|error| format!("proxy: {error}"))?;
    let status = head.split(|byte| *byte == b' ').nth(1);
    if status == Some(b"200") {
        Ok(stream)
    } else {
        Err("the proxy refused CONNECT".to_owned())
    }
}

async fn request(
    token: &ConnectorToken,
    csr: &str,
    tls: Arc<rustls::ClientConfig>,
    proxy: Option<(String, u16)>,
) -> Result<ConnectorConfiguration, JoinError> {
    let (authority, host, port) = server_address(&token.server)?;
    let tcp = dial(&host, port, proxy)
        .await
        .map_err(|error| unavailable("dial the relay", error))?;
    let name = rustls::pki_types::ServerName::try_from(host.trim_matches(['[', ']']).to_owned())
        .map_err(|error| unavailable("server name", error))?;
    let stream = TlsConnector::from(tls)
        .connect(name, tcp)
        .await
        .map_err(|error| unavailable("TLS to the relay", error))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|error| unavailable("HTTP to the relay", error))?;
    let driver = tokio::spawn(connection);
    let body = serde_json::to_vec(&EnrollRequest {
        csr: csr.to_owned(),
    })
    .map_err(|error| unavailable("enrollment request", error))?;
    let bearer = enrollment_bearer(&token.secret);
    let request = Request::post(format!("{ENROLL_PATH}/{}", token.tunnel_id))
        .header(header::HOST, authority)
        .header(header::AUTHORIZATION, format!("Bearer {}", *bearer))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json")
        .body(Full::new(Bytes::from(body)))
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
        StatusCode::UNAUTHORIZED => Err(JoinError::Rejected(Rejection::TokenUnknown)),
        StatusCode::GONE => Err(JoinError::Rejected(Rejection::DeviceRevoked)),
        StatusCode::CONFLICT => Err(JoinError::Rejected(Rejection::KeyReplaced)),
        other => Err(JoinError::Unavailable(format!(
            "the relay answered {other}"
        ))),
    }
}
