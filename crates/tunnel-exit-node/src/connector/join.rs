//! Joining the relay a connector token names.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tunnel_connector::{
    ConnectorConfiguration, ConnectorToken, DOOR_KEY_PATH, DoorKey, DoorKeyRequest, ENROLL_PATH,
    EnrollRequest, HTTP_PROXY, enrollment_bearer,
};
use url::Url;

use super::Rejection;

const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_ANSWER_BYTES: usize = 64 * 1024;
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

/// A connection to `host`, through the proxy when there is one.
pub(super) async fn dial(
    host: &str,
    port: u16,
    proxy: Option<(String, u16)>,
) -> Result<TcpStream, String> {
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

/// One request to the relay at `server`, and the whole of its answer.
pub(super) async fn send(
    server: &str,
    request: http::request::Builder,
    body: Vec<u8>,
    tls: Arc<rustls::ClientConfig>,
    proxy: Option<(String, u16)>,
) -> Result<(StatusCode, Bytes), JoinError> {
    tokio::time::timeout(ANSWER_TIMEOUT, exchange(server, request, body, tls, proxy))
        .await
        .map_err(|_| JoinError::Unavailable("the relay did not answer in time".into()))?
}

async fn exchange(
    server: &str,
    request: http::request::Builder,
    body: Vec<u8>,
    tls: Arc<rustls::ClientConfig>,
    proxy: Option<(String, u16)>,
) -> Result<(StatusCode, Bytes), JoinError> {
    let (authority, host, port) = server_address(server)?;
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
    let has_type = request
        .headers_ref()
        .is_some_and(|headers| headers.contains_key(header::CONTENT_TYPE));
    let request = if has_type {
        request
    } else {
        request.header(header::CONTENT_TYPE, "application/json")
    };
    let request = request
        .header(header::HOST, authority)
        .header(header::ACCEPT, "application/json")
        .body(Full::new(Bytes::from(body)))
        .map_err(|error| unavailable("request", error))?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|error| unavailable("request", error))?;
    let status = response.status();
    let body = Limited::new(response.into_body(), MAX_ANSWER_BYTES)
        .collect()
        .await
        .map_err(|error| unavailable("the relay's answer", error))?
        .to_bytes();
    driver.abort();
    Ok((status, body))
}

/// A request that only the holder of this token can make.
fn by_token(method: Method, token: &ConnectorToken, path: &str) -> http::request::Builder {
    let bearer = enrollment_bearer(&token.secret);
    Request::builder()
        .method(method)
        .uri(format!("{ENROLL_PATH}/{}{path}", token.tunnel_id))
        .header(header::AUTHORIZATION, format!("Bearer {}", *bearer))
}

pub(super) async fn join(
    token: &ConnectorToken,
    csr: &str,
    tls: Arc<rustls::ClientConfig>,
    proxy: Option<(String, u16)>,
) -> Result<ConnectorConfiguration, JoinError> {
    let body = serde_json::to_vec(&EnrollRequest {
        csr: csr.to_owned(),
        http_proxy: HTTP_PROXY,
    })
    .map_err(|error| unavailable("enrollment request", error))?;
    let request = by_token(Method::POST, token, "");
    let (status, body) = send(&token.server, request, body, tls, proxy).await?;
    if status == StatusCode::OK {
        return serde_json::from_slice(&body)
            .map_err(|error| unavailable("enrollment response", error));
    }
    Err(refusal(status))
}

/// Have the relay know the tickets of this device's apps by `door_key`.
pub(super) async fn tell_door_key(
    token: &ConnectorToken,
    door_key: DoorKey,
    tls: Arc<rustls::ClientConfig>,
    proxy: Option<(String, u16)>,
) -> Result<(), JoinError> {
    let body = serde_json::to_vec(&DoorKeyRequest { door_key })
        .map_err(|error| unavailable("door key", error))?;
    let request = by_token(Method::PUT, token, DOOR_KEY_PATH);
    match send(&token.server, request, body, tls, proxy).await? {
        // One from before there were tickets has nothing to remember.
        (StatusCode::NO_CONTENT | StatusCode::NOT_FOUND, _) => Ok(()),
        (status, _) => Err(refusal(status)),
    }
}

/// End the device and its address.
pub(super) async fn leave(
    token: &ConnectorToken,
    tls: Arc<rustls::ClientConfig>,
    proxy: Option<(String, u16)>,
) -> Result<(), JoinError> {
    let request = by_token(Method::DELETE, token, "");
    match send(&token.server, request, Vec::new(), tls, proxy).await? {
        (StatusCode::NO_CONTENT, _) => Ok(()),
        (status, _) => Err(refusal(status)),
    }
}

fn refusal(status: StatusCode) -> JoinError {
    match status {
        StatusCode::UNAUTHORIZED => JoinError::Rejected(Rejection::TokenUnknown),
        StatusCode::GONE => JoinError::Rejected(Rejection::DeviceRevoked),
        StatusCode::CONFLICT => JoinError::Rejected(Rejection::KeyReplaced),
        other => JoinError::Unavailable(format!("the relay answered {other}")),
    }
}
