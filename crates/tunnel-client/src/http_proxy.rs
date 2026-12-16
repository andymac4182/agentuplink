//! Device-side fixed-origin HTTP proxy export.
//!
//! The relay authenticates and admits an `http-forward/1` exchange before it
//! reaches this module.  The device export then forwards the exchange to one
//! configured origin.  The origin is deliberately configuration-only: no
//! request header can select a host, scheme, port, or path prefix.

mod destination;

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Request, Response, Uri, Version};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tunnel_http_bridge::{BridgeConfig, ChannelBody, HandlerCancellation};
use tunnel_http_forward::proxy::{
    DEFAULT_REQUEST_BYTES, DEFAULT_RESPONSE_BYTES, REQUEST_HEADERS, RESPONSE_HEADERS, policies,
};

use crate::http_forward::{HttpBody, HttpExport, HttpHandler, HttpHandlerError, HttpHandlerFuture};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const DESTINATION_HOST_HEADER: &str = "x-destination-host";
const DESTINATION_SCHEME_HEADER: &str = "x-destination-scheme";

/// A device-side HTTP export with one fixed upstream origin.
///
/// `upstream` must be an absolute `http://` or `https://` origin with no path,
/// query, fragment, credentials, or caller-controlled destination.  The
/// destination module applies the address policy before any socket is opened.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpProxyConfig {
    #[serde(default)]
    pub upstream: String,
}

impl HttpProxyConfig {
    /// Validate the fixed-origin configuration.
    ///
    /// # Errors
    /// Returns a stable, payload-free configuration error.
    pub fn validate(&self) -> Result<(), &'static str> {
        destination::validate(self)
    }

    /// Build the authenticated `http-forward/1` export.
    ///
    /// The returned handler owns no listener and consults no ambient proxy
    /// configuration.  It opens a direct TCP connection to the validated
    /// fixed origin, optionally wraps it in rustls, and runs a hyper HTTP/1
    /// client connection with the request body streamed through the bounded
    /// bridge body.
    pub fn export(&self) -> Result<HttpExport, &'static str> {
        self.validate()?;
        let profile = policies(DEFAULT_REQUEST_BYTES, DEFAULT_RESPONSE_BYTES)?;
        let config = self.clone();
        let handler: Arc<dyn HttpHandler> =
            Arc::new(move |request: Request<ChannelBody>| -> HttpHandlerFuture {
                let config = config.clone();
                Box::pin(async move { serve_request(&config, request).await })
            });
        Ok(HttpExport {
            profile: Arc::new(profile),
            config: BridgeConfig::default(),
            handler,
        })
    }
}

async fn serve_request(
    config: &HttpProxyConfig,
    request: Request<ChannelBody>,
) -> Result<Response<HttpBody>, HttpHandlerError> {
    let cancellation = request
        .extensions()
        .get::<HandlerCancellation>()
        .map(|handler| handler.0.clone())
        .unwrap_or_default();
    if cancellation.is_cancelled() {
        return Err(HttpHandlerError);
    }
    // If this future fails or is dropped before the head is handed back,
    // stop the connection driver even when no bridge token was provided.
    let cancel_on_failure = cancellation.clone().drop_guard();

    let (parts, body) = request.into_parts();
    reject_device_destination_headers(&parts.headers)?;
    if parts.method == http::Method::CONNECT {
        return Err(HttpHandlerError);
    }
    let uri = origin_form_uri(&parts.uri)?;
    let origin = destination::origin(config).map_err(|_| HttpHandlerError)?;
    let host = HeaderValue::from_str(origin.as_str()).map_err(|_| HttpHandlerError)?;
    let request = build_upstream_request(parts, body, uri, host)?;

    let tcp = tokio::select! {
        _ = cancellation.cancelled() => return Err(HttpHandlerError),
        result = tokio::time::timeout(CONNECT_TIMEOUT, destination::connect(config)) => {
            result.map_err(|_| HttpHandlerError)??
        }
    };

    let response = if config.upstream.starts_with("https://") {
        let name = server_name(origin.host())?;
        let tls = tokio::select! {
            _ = cancellation.cancelled() => return Err(HttpHandlerError),
            result = tokio::time::timeout(
                CONNECT_TIMEOUT,
                TlsConnector::from(client_config()).connect(name, tcp),
            ) => result.map_err(|_| HttpHandlerError)?.map_err(|_| HttpHandlerError)?,
        };
        send_upstream(tls, request, cancellation.clone()).await
    } else {
        send_upstream(tcp, request, cancellation.clone()).await
    };

    let response = response_to_handler(response?)?;
    cancel_on_failure.disarm();
    Ok(response)
}

fn build_upstream_request(
    parts: http::request::Parts,
    body: ChannelBody,
    uri: Uri,
    host: HeaderValue,
) -> Result<Request<ChannelBody>, HttpHandlerError> {
    let mut headers = HeaderMap::new();
    for (name, value) in &parts.headers {
        if is_rejected_request_header(name) {
            return Err(HttpHandlerError);
        }
        if !REQUEST_HEADERS.contains(&name.as_str()) {
            // This includes all credentials, routing metadata, hop-by-hop
            // fields, and relay-only control fields.  Nothing is copied to
            // the fixed-origin service unless it is explicitly allowlisted.
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    // The backend must see the configured origin, never a consumer-supplied
    // Host or an authority from the request target.
    headers.insert(header::HOST, host);

    let mut request = Request::from_parts(parts, body);
    *request.uri_mut() = uri;
    *request.version_mut() = Version::HTTP_11;
    *request.headers_mut() = headers;
    request.extensions_mut().clear();
    Ok(request)
}

fn origin_form_uri(uri: &Uri) -> Result<Uri, HttpHandlerError> {
    if uri.scheme().is_some() || uri.authority().is_some() {
        return Err(HttpHandlerError);
    }
    let path = uri
        .path_and_query()
        .map(http::uri::PathAndQuery::as_str)
        .ok_or(HttpHandlerError)?;
    if !path.starts_with('/') || path == "*" {
        return Err(HttpHandlerError);
    }
    Uri::try_from(path).map_err(|_| HttpHandlerError)
}

fn reject_device_destination_headers(headers: &HeaderMap) -> Result<(), HttpHandlerError> {
    if headers.contains_key(DESTINATION_HOST_HEADER)
        || headers.contains_key(DESTINATION_SCHEME_HEADER)
    {
        return Err(HttpHandlerError);
    }
    Ok(())
}

fn is_rejected_request_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "expect"
            | "content-length"
            | "content-encoding"
    )
}

fn server_name(host: &str) -> Result<ServerName<'static>, HttpHandlerError> {
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return Ok(ServerName::IpAddress(address.into()));
    }
    ServerName::try_from(host.to_owned()).map_err(|_| HttpHandlerError)
}

async fn send_upstream<S>(
    stream: S,
    request: Request<ChannelBody>,
    cancellation: CancellationToken,
) -> Result<Response<Incoming>, HttpHandlerError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = tokio::select! {
        _ = cancellation.cancelled() => return Err(HttpHandlerError),
        result = tokio::time::timeout(
            CONNECT_TIMEOUT,
            http1::handshake(TokioIo::new(stream)),
        ) => result.map_err(|_| HttpHandlerError)?.map_err(|_| HttpHandlerError)?,
    };
    let driver_cancellation = cancellation.clone();
    tokio::spawn(async move {
        let result = tokio::select! {
            _ = driver_cancellation.cancelled() => Ok(()),
            result = connection => result,
        };
        if result.is_err() {
            driver_cancellation.cancel();
        }
    });

    tokio::select! {
        _ = cancellation.cancelled() => Err(HttpHandlerError),
        result = tokio::time::timeout(RESPONSE_HEAD_TIMEOUT, sender.send_request(request)) => {
            result.map_err(|_| HttpHandlerError)?.map_err(|_| HttpHandlerError)
        }
    }
}

fn response_to_handler(
    response: Response<Incoming>,
) -> Result<Response<HttpBody>, HttpHandlerError> {
    let (parts, body) = response.into_parts();
    // Hyper has already consumed the HTTP/1 message framing. Never forward
    // it or fields nominated by Connection. In particular, ordinary chunked
    // responses and Connection: close are valid on the upstream leg.
    if parts.status.is_informational() || !valid_response_headers(&parts.headers) {
        return Err(HttpHandlerError);
    }

    let mut headers = HeaderMap::new();
    for (name, value) in &parts.headers {
        if RESPONSE_HEADERS.contains(&name.as_str()) {
            headers.append(name.clone(), value.clone());
        }
    }
    let body = body
        .map_err(|error| Box::new(error) as Box<dyn std::error::Error + Send + Sync>)
        .boxed();
    Response::builder()
        .status(parts.status)
        .version(Version::HTTP_11)
        .body(body)
        .map_err(|_| HttpHandlerError)
        .map(|mut response| {
            *response.headers_mut() = headers;
            response
        })
}

fn valid_response_headers(headers: &HeaderMap) -> bool {
    // There is no upgrade, trailer or content-coding negotiation on the
    // tunnel. Do not strip a coding and return still-encoded data.
    if headers.contains_key(header::UPGRADE) || headers.contains_key(header::TRAILER) {
        return false;
    }
    for (name, supported) in [
        (header::CONTENT_ENCODING, "identity"),
        (header::TRANSFER_ENCODING, "chunked"),
    ] {
        let mut values = headers.get_all(name).iter();
        if let Some(value) = values.next()
            && (values.next().is_some()
                || !value.as_bytes().eq_ignore_ascii_case(supported.as_bytes()))
        {
            return false;
        }
    }
    headers.get_all(header::CONNECTION).iter().all(|value| {
        value.to_str().is_ok_and(|value| {
            value.split(',').all(|token| {
                let token = token.trim();
                !token.eq_ignore_ascii_case("upgrade")
                    && !RESPONSE_HEADERS
                        .iter()
                        .any(|field| token.eq_ignore_ascii_case(field))
            })
        })
    })
}

fn client_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("rustls default protocol versions are valid")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::BodyExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn accepts_standard_framing_and_rejects_unsupported_upstream_headers() {
        for (name, value, allowed) in [
            ("connection", "close", true),
            ("connection", "Keep-Alive", true),
            ("connection", "close, ETag", false),
            ("transfer-encoding", "chunked", true),
            ("transfer-encoding", "gzip, chunked", false),
            ("content-encoding", "gzip", false),
            ("trailer", "digest", false),
            ("upgrade", "websocket", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(name, HeaderValue::from_static(value));
            assert_eq!(valid_response_headers(&headers), allowed, "{name}");
        }
    }

    #[test]
    fn default_config_has_no_upstream() {
        assert_eq!(
            HttpProxyConfig::default().validate(),
            Err("http proxy upstream is invalid")
        );
    }

    #[test]
    fn unknown_configuration_fields_are_rejected() {
        let error = serde_json::from_str::<HttpProxyConfig>(
            r#"{"upstream":"https://example.test","allow_public":true}"#,
        )
        .expect_err("unknown field accepted");
        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn origin_form_keeps_raw_path_and_query() {
        let uri = Uri::try_from("/a%2Fb?x=%2B&y=z").expect("URI");
        assert_eq!(
            origin_form_uri(&uri).expect("origin form").to_string(),
            "/a%2Fb?x=%2B&y=z"
        );
    }

    #[test]
    fn destination_override_headers_are_rejected() {
        let mut headers = HeaderMap::new();
        headers.insert(
            DESTINATION_HOST_HEADER,
            HeaderValue::from_static("example.test"),
        );
        assert!(reject_device_destination_headers(&headers).is_err());
        headers.clear();
        headers.insert(DESTINATION_SCHEME_HEADER, HeaderValue::from_static("http"));
        assert!(reject_device_destination_headers(&headers).is_err());
    }

    #[tokio::test]
    async fn forwards_raw_target_and_safe_headers_to_fixed_http_origin() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("listener");
        let port = listener.local_addr().expect("listener address").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = socket.read(&mut buffer).await.expect("read request");
                assert!(read > 0, "upstream closed before request headers");
                request.extend_from_slice(&buffer[..read]);
                assert!(request.len() <= 8 * 1024, "request headers exceeded bound");
            }
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\nconnection: close\r\ntransfer-encoding: chunked\r\nx-upstream-secret: hidden\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n",
                )
                .await
                .expect("write response");
            request
        });

        let config = HttpProxyConfig {
            upstream: format!("http://127.0.0.1:{port}"),
        };
        let cancellation = CancellationToken::new();
        let mut request = Request::builder()
            .method(http::Method::GET)
            .uri("/raw%2Fpath?q=a%2Bb")
            .header("accept", "text/plain")
            .header("authorization", "synthetic-secret")
            .header("host", "consumer.example")
            .body(ChannelBody::full(Bytes::new()))
            .expect("request");
        request
            .extensions_mut()
            .insert(HandlerCancellation(cancellation.clone()));
        let response = serve_request(&config, request)
            .await
            .expect("proxy response");
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("text/plain"))
        );
        assert!(!response.headers().contains_key("x-upstream-secret"));
        assert!(!response.headers().contains_key(header::CONNECTION));
        assert!(!response.headers().contains_key(header::TRANSFER_ENCODING));
        let body = response
            .into_body()
            .collect()
            .await
            .expect("response body")
            .to_bytes();
        assert_eq!(body.as_ref(), b"hello");
        let request = server.await.expect("server task");
        let request = String::from_utf8(request).expect("HTTP request");
        assert!(request.starts_with("GET /raw%2Fpath?q=a%2Bb HTTP/1.1\r\n"));
        assert!(request.contains("host: 127.0.0.1:"));
        assert!(request.contains("accept: text/plain"));
        assert!(!request.to_ascii_lowercase().contains("authorization:"));
        cancellation.cancel();
    }
}
