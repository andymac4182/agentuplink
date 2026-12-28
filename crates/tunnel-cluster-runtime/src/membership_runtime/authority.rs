use std::{fmt, net::IpAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, Uri, body::Incoming, client::conn::http1};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::{net::TcpStream, task::JoinHandle};
use tokio_rustls::TlsConnector;

use crate::{
    config::ClusterConfig,
    redis_connection::{RedisTlsMaterialKind, read_material},
};

use super::types::{
    CheckpointAuthority, CheckpointAuthorityError, CheckpointRequest, CheckpointResponse,
    MAX_AUTHORITY_ENDPOINT_BYTES, MAX_CHECKPOINT_BYTES, MAX_CHECKPOINT_REQUEST_TIMEOUT,
    MembershipFuture,
};

/// Parsed, operator-configured HTTPS endpoint used by the rustls authority
/// client.  It contains no credentials and cannot be changed by a request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ParsedAuthorityEndpoint {
    uri: Uri,
    authority: String,
    pub(super) host: String,
    pub(super) port: u16,
    server_name: ServerName<'static>,
}

impl ParsedAuthorityEndpoint {
    pub(super) fn parse(endpoint: &str) -> Result<Self, CheckpointAuthorityError> {
        if endpoint.is_empty()
            || endpoint.len() > MAX_AUTHORITY_ENDPOINT_BYTES
            || endpoint
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return Err(CheckpointAuthorityError::InvalidEndpoint);
        }
        let uri: Uri = endpoint
            .parse()
            .map_err(|_| CheckpointAuthorityError::InvalidEndpoint)?;
        if uri.scheme_str() != Some("https") || uri.query().is_some() {
            return Err(CheckpointAuthorityError::InvalidEndpoint);
        }
        let authority = uri
            .authority()
            .ok_or(CheckpointAuthorityError::InvalidEndpoint)?;
        if authority.as_str().contains('@') {
            return Err(CheckpointAuthorityError::InvalidEndpoint);
        }
        let authority_text = authority.as_str().to_owned();
        let authority_host = authority.host();
        let host = authority_host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(authority_host)
            .to_owned();
        if host.is_empty() {
            return Err(CheckpointAuthorityError::InvalidEndpoint);
        }
        let port = authority.port_u16().unwrap_or(443);
        if port == 0 {
            return Err(CheckpointAuthorityError::InvalidEndpoint);
        }
        let server_name = if let Ok(ip) = host.parse::<IpAddr>() {
            ServerName::IpAddress(ip.into())
        } else {
            ServerName::try_from(host.clone())
                .map_err(|_| CheckpointAuthorityError::InvalidEndpoint)?
        };
        Ok(Self {
            uri,
            authority: authority_text,
            host,
            port,
            server_name,
        })
    }

    pub(super) fn request_target(&self) -> &str {
        self.uri
            .path_and_query()
            .map_or("/", |path_and_query| path_and_query.as_str())
    }
}

/// Actual HTTPS checkpoint authority adapter.  It uses rustls server
/// verification against the operator-provisioned CA bundle and Hyper's HTTP/1
/// client connection over a Tokio TCP/TLS stream.  There is no plaintext or
/// certificate-skipping fallback.
pub struct HttpsCheckpointAuthority {
    endpoint: ParsedAuthorityEndpoint,
    tls: Arc<ClientConfig>,
    timeout: Duration,
}

impl fmt::Debug for HttpsCheckpointAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpsCheckpointAuthority")
            .field("host", &self.endpoint.host)
            .field("port", &self.endpoint.port)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl HttpsCheckpointAuthority {
    /// Construct from an endpoint and PEM trust bundle.  The trust bundle is
    /// copied into rustls state; private keys are neither accepted nor needed.
    pub fn new(
        endpoint: impl AsRef<str>,
        trust_bundle_pem: &[u8],
        timeout: Duration,
    ) -> Result<Self, CheckpointAuthorityError> {
        let endpoint = ParsedAuthorityEndpoint::parse(endpoint.as_ref())?;
        if timeout.is_zero() || timeout > MAX_CHECKPOINT_REQUEST_TIMEOUT {
            return Err(CheckpointAuthorityError::InvalidRequest);
        }
        let roots = parse_root_certificates(trust_bundle_pem)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| CheckpointAuthorityError::InvalidTrustBundle)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        tls.resumption = rustls::client::Resumption::disabled();
        tls.enable_early_data = false;
        Ok(Self {
            endpoint,
            tls: Arc::new(tls),
            timeout,
        })
    }

    /// Construct a mutually authenticated HTTPS client. Invalid configured
    /// credentials fail here; neither construction nor requests fall back to
    /// an anonymous client. HTTPS identity is independent of signing trust.
    pub fn new_with_client_identity(
        endpoint: impl AsRef<str>,
        trust_bundle_pem: &[u8],
        client_certificate_pem: &[u8],
        client_private_key_pem: &[u8],
        timeout: Duration,
    ) -> Result<Self, CheckpointAuthorityError> {
        let endpoint = ParsedAuthorityEndpoint::parse(endpoint.as_ref())?;
        if timeout.is_zero() || timeout > MAX_CHECKPOINT_REQUEST_TIMEOUT {
            return Err(CheckpointAuthorityError::InvalidRequest);
        }
        // Preserve the distinct trust-bundle failure before loading identity.
        parse_root_certificates(trust_bundle_pem)?;
        let tls = tunnel_transport::load_direct_device_client_config_from_pem_with_alpn(
            client_certificate_pem,
            client_private_key_pem,
            trust_bundle_pem,
            &[b"http/1.1"],
        )
        .map_err(|_| CheckpointAuthorityError::InvalidClientIdentity)?;
        Ok(Self {
            endpoint,
            tls,
            timeout,
        })
    }

    /// Construct from the operator-provisioned cluster paths.
    pub fn from_cluster_config(cluster: &ClusterConfig) -> Result<Self, CheckpointAuthorityError> {
        let trust_bundle = std::fs::read(&cluster.checkpoint_authority_trust_path)
            .map_err(|_| CheckpointAuthorityError::InvalidTrustBundle)?;
        let timeout = Duration::from_secs(cluster.checkpoint_timeout_seconds);
        match (
            &cluster.checkpoint_authority_client_cert_chain,
            &cluster.checkpoint_authority_client_private_key,
        ) {
            (None, None) => Self::new(
                &cluster.checkpoint_authority_endpoint,
                &trust_bundle,
                timeout,
            ),
            (Some(chain), Some(key)) => {
                let certificate =
                    read_material(chain, RedisTlsMaterialKind::ClientCertificate, false)
                        .map_err(|_| CheckpointAuthorityError::InvalidClientIdentity)?;
                let private_key = read_material(key, RedisTlsMaterialKind::ClientPrivateKey, true)
                    .map_err(|_| CheckpointAuthorityError::InvalidClientIdentity)?;
                Self::new_with_client_identity(
                    &cluster.checkpoint_authority_endpoint,
                    &trust_bundle,
                    &certificate,
                    &private_key,
                    timeout,
                )
            }
            _ => Err(CheckpointAuthorityError::InvalidClientIdentity),
        }
    }

    async fn fetch_inner(
        &self,
        request: CheckpointRequest,
    ) -> Result<CheckpointResponse, CheckpointAuthorityError> {
        let body =
            serde_json::to_vec(&request).map_err(|_| CheckpointAuthorityError::InvalidRequest)?;
        let tcp = TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port))
            .await
            .map_err(|_| CheckpointAuthorityError::Transport)?;
        tcp.set_nodelay(true)
            .map_err(|_| CheckpointAuthorityError::Transport)?;
        let tls = TlsConnector::from(Arc::clone(&self.tls))
            .connect(self.endpoint.server_name.clone(), tcp)
            .await
            .map_err(|_| CheckpointAuthorityError::Transport)?;
        let io = TokioIo::new(tls);
        let (mut sender, connection) = http1::handshake(io)
            .await
            .map_err(|_| CheckpointAuthorityError::Transport)?;
        let mut driver = HttpDriver::spawn(connection);
        let request = Request::builder()
            .method(Method::POST)
            .uri(self.endpoint.request_target())
            .header("host", self.endpoint.authority.as_str())
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .header("content-length", body.len().to_string())
            .body(Full::<Bytes>::from(Bytes::from(body)))
            .map_err(|_| CheckpointAuthorityError::InvalidRequest)?;
        let result = self.send_request(&mut sender, request).await;
        driver.shutdown().await;
        result
    }

    async fn send_request(
        &self,
        sender: &mut http1::SendRequest<Full<Bytes>>,
        request: Request<Full<Bytes>>,
    ) -> Result<CheckpointResponse, CheckpointAuthorityError> {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| CheckpointAuthorityError::Transport)?;
        if response.status() != StatusCode::OK {
            return Err(CheckpointAuthorityError::HttpStatus(
                response.status().as_u16(),
            ));
        }
        if let Some(content_length) = response.headers().get("content-length") {
            let content_length = content_length
                .to_str()
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
                .ok_or(CheckpointAuthorityError::InvalidResponse)?;
            if content_length > MAX_CHECKPOINT_BYTES {
                return Err(CheckpointAuthorityError::BodyTooLarge);
            }
        }
        read_checkpoint_body(response.into_body()).await
    }
}

impl CheckpointAuthority for HttpsCheckpointAuthority {
    fn fetch_checkpoint<'a>(
        &'a self,
        request: CheckpointRequest,
    ) -> MembershipFuture<'a, Result<CheckpointResponse, CheckpointAuthorityError>> {
        Box::pin(async move {
            request.validate()?;
            match tokio::time::timeout(self.timeout, self.fetch_inner(request)).await {
                Ok(result) => result,
                Err(_) => Err(CheckpointAuthorityError::DeadlineExceeded),
            }
        })
    }
}

struct HttpDriver {
    task: Option<JoinHandle<Result<(), hyper::Error>>>,
}

impl HttpDriver {
    fn spawn<I>(connection: hyper::client::conn::http1::Connection<I, Full<Bytes>>) -> Self
    where
        I: hyper::rt::Read + hyper::rt::Write + Send + Unpin + 'static,
    {
        Self {
            task: Some(tokio::spawn(connection)),
        }
    }

    async fn shutdown(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for HttpDriver {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn read_checkpoint_body(
    mut body: Incoming,
) -> Result<CheckpointResponse, CheckpointAuthorityError> {
    let mut bytes = Vec::with_capacity(MAX_CHECKPOINT_BYTES.min(4 * 1024));
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| CheckpointAuthorityError::InvalidResponse)?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if bytes.len().saturating_add(data.len()) > MAX_CHECKPOINT_BYTES {
            return Err(CheckpointAuthorityError::BodyTooLarge);
        }
        bytes.extend_from_slice(&data);
    }
    CheckpointResponse::new(bytes).map_err(|_| CheckpointAuthorityError::InvalidResponse)
}

fn parse_root_certificates(pem: &[u8]) -> Result<RootCertStore, CheckpointAuthorityError> {
    let mut reader = std::io::BufReader::new(pem);
    let certificates = tunnel_transport::pem::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CheckpointAuthorityError::InvalidTrustBundle)?;
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots
            .add(certificate)
            .map_err(|_| CheckpointAuthorityError::InvalidTrustBundle)?;
    }
    if roots.is_empty() {
        return Err(CheckpointAuthorityError::InvalidTrustBundle);
    }
    Ok(roots)
}
