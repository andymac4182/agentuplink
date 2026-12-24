//! The few outgoing HTTPS calls, all of them to identity providers.

use std::{fmt, path::Path, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{Request, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, de::DeserializeOwned};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

const TIMEOUT: Duration = Duration::from_secs(8);
const MAX_BODY: usize = 1024 * 1024;

#[derive(Debug)]
pub(crate) enum FetchError {
    Unreachable(String),
    /// The status and, when the answer is an OAuth error, its code.
    Status(u16, String),
    Body,
}

impl fmt::Display for FetchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable(reason) => write!(formatter, "unreachable: {reason}"),
            Self::Status(status, code) => {
                write!(formatter, "answered {status} {}", code.escape_debug())
            }
            Self::Body => formatter.write_str("answered something unexpected"),
        }
    }
}

#[derive(Clone)]
pub(crate) struct HttpsClient(Arc<rustls::ClientConfig>);

impl HttpsClient {
    /// As [`Self::new`], with the CAs in a file when there is one.
    pub(crate) fn from_file(ca: Option<&Path>) -> Result<Self, String> {
        let pem = ca
            .map(|path| std::fs::read(path).map_err(|error| format!("{}: {error}", path.display())))
            .transpose()?;
        Self::new(pem.as_deref())
    }

    /// Trust the public CAs, or only `ca_pem` when given.
    pub(crate) fn new(ca_pem: Option<&[u8]>) -> Result<Self, String> {
        let public;
        let ca_pem = if let Some(pem) = ca_pem {
            pem
        } else {
            public = webpki_root_certs::TLS_SERVER_ROOT_CERTS
                .iter()
                .map(|root| t3_connect_tunnel::certificate_pem(root.as_ref()))
                .collect::<String>();
            public.as_bytes()
        };
        tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(ca_pem, &[b"http/1.1"])
            .map(Self)
            .map_err(|error| error.to_string())
    }

    pub(crate) async fn json<T: DeserializeOwned>(
        &self,
        url: &str,
        request: http::request::Builder,
        body: Bytes,
    ) -> Result<T, FetchError> {
        let bytes = tokio::time::timeout(TIMEOUT, self.fetch(url, request, body))
            .await
            .map_err(|_| FetchError::Unreachable("timeout".into()))??;
        serde_json::from_slice(&bytes).map_err(|_| FetchError::Body)
    }

    async fn fetch(
        &self,
        url: &str,
        request: http::request::Builder,
        body: Bytes,
    ) -> Result<Bytes, FetchError> {
        let unreachable = |error: &dyn fmt::Display| FetchError::Unreachable(error.to_string());
        let url = Url::parse(url).map_err(|error| unreachable(&error))?;
        let host = url
            .host_str()
            .ok_or(FetchError::Unreachable("no host".into()))?;
        let port = url.port().unwrap_or(443);
        let dialed = host.trim_matches(['[', ']']).to_owned();
        let tcp = TcpStream::connect((dialed.as_str(), port))
            .await
            .map_err(|error| unreachable(&error))?;
        let name = rustls::pki_types::ServerName::try_from(dialed.clone())
            .map_err(|error| unreachable(&error))?;
        let tls = TlsConnector::from(self.0.clone())
            .connect(name, tcp)
            .await
            .map_err(|error| unreachable(&error))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|error| unreachable(&error))?;
        let driver = tokio::spawn(connection);
        let target = url[url::Position::BeforePath..url::Position::AfterQuery].to_owned();
        let authority = url[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
        let request: Request<Full<Bytes>> = request
            .uri(target)
            .header(header::HOST, authority)
            .header(header::ACCEPT, "application/json")
            // GitHub refuses a request without one.
            .header(header::USER_AGENT, "agentuplink")
            .body(Full::new(body))
            .map_err(|error| unreachable(&error))?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| unreachable(&error))?;
        let status = response.status();
        let body = Limited::new(response.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|_| FetchError::Body)?
            .to_bytes();
        driver.abort();
        if !status.is_success() {
            #[derive(Deserialize)]
            struct Refusal {
                error: String,
            }
            let code = serde_json::from_slice::<Refusal>(&body)
                .map(|refusal| refusal.error.chars().take(64).collect())
                .unwrap_or_default();
            return Err(FetchError::Status(status.as_u16(), code));
        }
        Ok(body)
    }
}
