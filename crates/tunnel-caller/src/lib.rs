#![forbid(unsafe_code)]
#![deny(missing_docs)]
//! A small, direct HTTPS SDK for granted Agent Uplink services.
//!
//! [`Caller`] owns one validated HTTPS origin. [`Caller::call`] opens a
//! fresh HTTP/1.1 connection. For repeated proxy requests,
//! [`Caller::connect_http2`] opens one bounded, reusable HTTP/2 connection.
//! [`Caller::connect_http2_pool`] shares the same call limit across several
//! connections for workloads with overlapping large transfers.
//! Each request authenticates the consumer with `Authorization` and
//! selects an HTTP proxy service with `x-service-id` plus either
//! `x-exit-node-id` or `x-exit-node-group-id`. The selector and service
//! headers are consumed by the relay and never reach a device.
//!
//! The SDK does not read proxy environment variables, follow redirects, retry
//! requests, or accept an arbitrary upstream URL. Request paths are retained
//! byte-for-byte after the same bounded origin-form checks as `http-proxy-v1`.
//! Workload credentials use a separate `x-authorization` field and are never
//! merged with the relay's `Authorization` token.
//!
//! The public caller connection prefers the provider's hybrid TLS 1.3 group by
//! default while retaining classical interoperability. Set
//! [`CallerConfig::require_hybrid`] to `true` to offer only
//! `X25519MLKEM768`; a classical-only relay then fails during TLS before any
//! HTTP request is sent.

use std::{fmt, future::Future, io, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version, header};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{Request, body::Incoming, client::conn::http1};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::task::AbortOnDropHandle;
use tunnel_http_forward::proxy::{
    DEFAULT_REQUEST_BYTES, DEFAULT_RESPONSE_BYTES, EXIT_NODE_GROUP_ID, EXIT_NODE_ID,
    REQUEST_HEADERS, RESPONSE_HEADERS, SERVICE_ID, WORKLOAD_AUTHORIZATION,
    policies as proxy_policies, valid_workload_authorization,
};
use tunnel_http_forward::{MAX_HEADER_VALUE_LEN, MAX_PATH_LEN, MAX_QUERY_LEN, validate_query};
use uuid::Uuid;

mod http2;

pub use http2::{HTTP2_MAX_IN_FLIGHT, HTTP2_MAX_IN_FLIGHT_CEILING, Http2CallError, Http2Caller};

/// The largest request body accepted by the caller configuration.
pub const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;
/// The largest response body the caller will collect.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024 * 1024;
/// The default request-body bound, matching `http-proxy-v1`.
pub const DEFAULT_CALLER_REQUEST_BYTES: usize = DEFAULT_REQUEST_BYTES as usize;
/// The default response-body bound, matching `http-proxy-v1`.
pub const DEFAULT_CALLER_RESPONSE_BYTES: usize = DEFAULT_RESPONSE_BYTES as usize;
/// The default deadline for one complete call, including response collection.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// The largest deadline accepted for one complete call.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const MAX_ORIGIN_BYTES: usize = 512;
const MAX_CUSTOM_ROOT_BYTES: usize = 1024 * 1024;

/// Errors returned by the bounded caller.
///
/// Error text deliberately contains no origin, path, header value, token, or
/// response body. Callers can classify failures without accidentally logging
/// a credential or a sensitive request target.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum CallerError {
    /// The configured origin is not one HTTPS authority.
    #[error("invalid HTTPS origin")]
    InvalidOrigin,
    /// The configured trust bundle could not be used.
    #[error("invalid TLS trust configuration")]
    InvalidTrust,
    /// [`CallerConfig::http2_max_in_flight`] is out of range.
    #[error("http2_max_in_flight must be 1..=1024")]
    InvalidInFlight,
    /// A request method, path, query, header, or identifier is invalid.
    #[error("invalid service request")]
    InvalidRequest,
    /// The request body exceeds the configured bound.
    #[error("request body exceeds the configured limit")]
    RequestTooLarge,
    /// The response body exceeds the configured bound.
    #[error("response body exceeds the configured limit")]
    ResponseTooLarge,
    /// The complete operation exceeded its deadline.
    #[error("service call timed out")]
    Timeout,
    /// TCP, TLS, or HTTP framing failed.
    #[error("service call transport failed")]
    Transport,
    /// The relay or service returned a response outside the pinned profile.
    #[error("service response is invalid")]
    InvalidResponse,
}

/// The trust source for the relay's TLS certificate.
///
/// `WebPki` uses the compiled Mozilla roots. `CustomPem` is useful for a
/// private relay CA and accepts only a bounded PEM certificate bundle. Neither
/// variant contains private key material.
#[derive(Clone)]
pub enum Trust {
    /// Use the compiled WebPKI roots.
    WebPki,
    /// Use the supplied PEM CA bundle instead of ambient system roots.
    CustomPem(Vec<u8>),
}

impl fmt::Debug for Trust {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WebPki => formatter.write_str("WebPki"),
            Self::CustomPem(pem) => formatter
                .debug_struct("CustomPem")
                .field("bytes", &pem.len())
                .finish(),
        }
    }
}

/// Bounds and TLS choices for a [`Caller`].
///
/// ```
/// use tunnel_caller::CallerConfig;
///
/// let config = CallerConfig {
///     require_hybrid: true,
///     ..CallerConfig::default()
/// };
/// assert!(config.require_hybrid);
/// ```
#[derive(Clone)]
pub struct CallerConfig {
    /// Maximum request body collected and sent by one call.
    pub request_body_bytes: usize,
    /// Maximum response body collected by one call.
    pub response_body_bytes: usize,
    /// Absolute deadline for TCP, TLS, HTTP, and response collection.
    pub timeout: Duration,
    /// The CA roots used to verify the relay.
    pub trust: Trust,
    /// Require the TLS 1.3 `X25519MLKEM768` hybrid key exchange group.
    ///
    /// The default is `false`: the AWS-LC provider prefers the hybrid group
    /// but retains classical groups for public TLS interoperability. When set,
    /// a classical-only relay is rejected before HTTP dispatch. This controls
    /// key exchange independently of the relay certificate's signature
    /// algorithm.
    pub require_hybrid: bool,
    /// Calls one [`Http2Caller`] may have in flight across all its
    /// connections, `1..=1024`. The default is [`HTTP2_MAX_IN_FLIGHT`].
    ///
    /// Rate is limited to this many calls for each call's duration: 16 calls
    /// of 0.4 s are 40 calls/s. Each call can hold one request and one
    /// response body, so lower those limits when you raise this one.
    pub http2_max_in_flight: usize,
}

impl fmt::Debug for CallerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallerConfig")
            .field("request_body_bytes", &self.request_body_bytes)
            .field("response_body_bytes", &self.response_body_bytes)
            .field("timeout", &self.timeout)
            .field("trust", &self.trust)
            .field("require_hybrid", &self.require_hybrid)
            .field("http2_max_in_flight", &self.http2_max_in_flight)
            .finish()
    }
}

impl Default for CallerConfig {
    fn default() -> Self {
        Self {
            request_body_bytes: DEFAULT_CALLER_REQUEST_BYTES,
            response_body_bytes: DEFAULT_CALLER_RESPONSE_BYTES,
            timeout: DEFAULT_TIMEOUT,
            trust: Trust::WebPki,
            require_hybrid: false,
            http2_max_in_flight: HTTP2_MAX_IN_FLIGHT,
        }
    }
}

impl CallerConfig {
    fn validate(&self) -> Result<(), CallerError> {
        if !(1..=MAX_REQUEST_BYTES).contains(&self.request_body_bytes)
            || !(1..=MAX_RESPONSE_BYTES).contains(&self.response_body_bytes)
            || !(Duration::from_millis(1)..=MAX_TIMEOUT).contains(&self.timeout)
        {
            return Err(CallerError::InvalidRequest);
        }
        if !(1..=HTTP2_MAX_IN_FLIGHT_CEILING).contains(&self.http2_max_in_flight) {
            return Err(CallerError::InvalidInFlight);
        }
        if let Trust::CustomPem(pem) = &self.trust
            && (pem.is_empty() || pem.len() > MAX_CUSTOM_ROOT_BYTES)
        {
            return Err(CallerError::InvalidTrust);
        }
        Ok(())
    }
}

/// One HTTPS authority. Paths, queries, fragments, credentials, and proxies
/// are intentionally not part of this value.
#[derive(Clone, Eq, PartialEq)]
pub struct Origin {
    host: String,
    authority: String,
    port: u16,
}

impl fmt::Debug for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Origin")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish()
    }
}

impl Origin {
    /// Parse one canonical `https://host[:port]` origin.
    pub fn https(source: &str) -> Result<Self, CallerError> {
        if source.is_empty()
            || source.len() > MAX_ORIGIN_BYTES
            || source
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return Err(CallerError::InvalidOrigin);
        }
        let uri = source
            .parse::<Uri>()
            .map_err(|_| CallerError::InvalidOrigin)?;
        if uri.scheme_str() != Some("https")
            || uri.query().is_some()
            || !matches!(uri.path(), "" | "/")
        {
            return Err(CallerError::InvalidOrigin);
        }
        let authority = uri.authority().ok_or(CallerError::InvalidOrigin)?;
        if authority.as_str().contains('@') || authority.as_str().ends_with(':') {
            return Err(CallerError::InvalidOrigin);
        }
        let authority_host = authority.host();
        let host = authority_host
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(authority_host)
            .to_ascii_lowercase();
        if host.is_empty() || host.contains(['/', '@', '?', '#', '[', ']']) {
            return Err(CallerError::InvalidOrigin);
        }
        let port = authority.port_u16().unwrap_or(443);
        if port == 0 {
            return Err(CallerError::InvalidOrigin);
        }
        if host.parse::<std::net::IpAddr>().is_err() {
            ServerName::try_from(host.clone()).map_err(|_| CallerError::InvalidOrigin)?;
        }
        let authority = authority.as_str().to_owned();
        Ok(Self {
            host,
            authority,
            port,
        })
    }

    /// Return the authority sent in the HTTP `Host` field.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// Return the configured hostname or IP literal.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Return the configured TCP port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Build an absolute URL for a validated path, without adding a query.
    pub fn url(&self, path_and_query: &str) -> Result<String, CallerError> {
        validate_path_and_query(path_and_query)?;
        Ok(format!("https://{}{}", self.authority, path_and_query))
    }
}

/// Select one directly addressed exit node or one active-active exit group.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Target {
    /// Route to one configured device UUID.
    ExitNode(Uuid),
    /// Route to one configured active-active group UUID.
    Group(Uuid),
}

/// The fixed service URL families exposed by the relay.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ServiceRoute {
    /// MCP over `http-forward`.
    Mcp,
    /// ACP over `http-forward`.
    Acp,
    /// The filesystem descriptor/upgrade route.
    Files,
    /// Computer-use over `http-forward`.
    Computer,
}

impl ServiceRoute {
    fn suffix(self) -> &'static str {
        match self {
            Self::Mcp => "http/mcp",
            Self::Acp => "http/acp",
            Self::Files => "fs",
            Self::Computer => "http/computer",
        }
    }
}

/// A bounded request to a granted service.
pub struct CallRequest {
    method: Method,
    path_and_query: String,
    headers: HeaderMap,
    body: Bytes,
    authorization: Option<String>,
    workload_authorization: Option<String>,
}

impl fmt::Debug for CallRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallRequest")
            .field("method", &self.method)
            .field("path_bytes", &self.path_and_query.len())
            .field("header_names", &self.headers.keys().collect::<Vec<_>>())
            .field("body_bytes", &self.body.len())
            .field("has_authorization", &self.authorization.is_some())
            .field(
                "has_workload_authorization",
                &self.workload_authorization.is_some(),
            )
            .finish()
    }
}

impl CallRequest {
    /// Create a request with an origin-form path and optional query.
    pub fn new(method: Method, path_and_query: impl Into<String>) -> Result<Self, CallerError> {
        if !matches!(
            method,
            Method::GET
                | Method::HEAD
                | Method::POST
                | Method::PUT
                | Method::PATCH
                | Method::DELETE
                | Method::OPTIONS
        ) {
            return Err(CallerError::InvalidRequest);
        }
        let path_and_query = path_and_query.into();
        validate_path_and_query(&path_and_query)?;
        Ok(Self {
            method,
            path_and_query,
            headers: HeaderMap::new(),
            body: Bytes::new(),
            authorization: None,
            workload_authorization: None,
        })
    }

    /// Create a GET request.
    pub fn get(path_and_query: impl Into<String>) -> Result<Self, CallerError> {
        Self::new(Method::GET, path_and_query)
    }

    /// Create a POST request.
    pub fn post(path_and_query: impl Into<String>) -> Result<Self, CallerError> {
        Self::new(Method::POST, path_and_query)
    }

    /// Set the complete request body. The caller bound is checked by
    /// [`Caller::call`] or [`Caller::call_device`].
    #[must_use]
    pub fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    /// Add one ordinary profile-allowlisted request header.
    pub fn with_header(mut self, name: &str, value: &str) -> Result<Self, CallerError> {
        let name = HeaderName::try_from(name).map_err(|_| CallerError::InvalidRequest)?;
        if !REQUEST_HEADERS
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(name.as_str()))
            || self.headers.contains_key(&name)
            || !valid_header_value(value)
        {
            return Err(CallerError::InvalidRequest);
        }
        let value = HeaderValue::try_from(value).map_err(|_| CallerError::InvalidRequest)?;
        self.headers.insert(name, value);
        Ok(self)
    }

    /// Set the relay's OIDC bearer token. It is sent only as `Authorization`.
    pub fn with_bearer_token(mut self, token: &str) -> Result<Self, CallerError> {
        if token.is_empty()
            || token.bytes().any(|byte| {
                byte.is_ascii_control() || byte.is_ascii_whitespace() || byte == b'\x7f'
            })
        {
            return Err(CallerError::InvalidRequest);
        }
        self.authorization = Some(format!("Bearer {token}"));
        Ok(self)
    }

    /// Set the optional workload credential sent separately as
    /// `x-authorization`. The service must be provisioned to forward it.
    pub fn with_workload_authorization(mut self, value: &str) -> Result<Self, CallerError> {
        if !valid_workload_authorization(value) {
            return Err(CallerError::InvalidRequest);
        }
        self.workload_authorization = Some(value.to_owned());
        Ok(self)
    }
}

/// A bounded response returned by a caller operation.
pub struct CallResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl fmt::Debug for CallResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallResponse")
            .field("status", &self.status)
            .field("header_names", &self.headers.keys().collect::<Vec<_>>())
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

impl CallResponse {
    /// Return the HTTP status.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// Return the allowlisted response headers.
    #[must_use]
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Return the collected response body.
    #[must_use]
    pub fn body(&self) -> &Bytes {
        &self.body
    }

    /// Consume the response body.
    #[must_use]
    pub fn into_body(self) -> Bytes {
        self.body
    }
}

/// A direct HTTPS service caller.
#[derive(Clone)]
pub struct Caller {
    origin: Origin,
    config: CallerConfig,
    tls: Arc<ClientConfig>,
}

impl fmt::Debug for Caller {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Caller")
            .field("origin", &self.origin)
            .field("config", &self.config)
            .finish()
    }
}

impl Caller {
    /// Construct a caller for one HTTPS origin and TLS trust policy.
    pub fn new(origin: Origin, config: CallerConfig) -> Result<Self, CallerError> {
        config.validate()?;
        let tls = client_config(&config.trust, config.require_hybrid)?;
        Ok(Self {
            origin,
            config,
            tls,
        })
    }

    /// Construct a caller from an HTTPS origin string and default bounds.
    pub fn from_https(source: &str) -> Result<Self, CallerError> {
        Self::new(Origin::https(source)?, CallerConfig::default())
    }

    /// Return this caller's one configured origin.
    #[must_use]
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// Return a full URL for a fixed-device service route.
    pub fn service_url(
        &self,
        device_id: Uuid,
        service_id: Uuid,
        route: ServiceRoute,
    ) -> Result<String, CallerError> {
        if device_id.is_nil() || service_id.is_nil() {
            return Err(CallerError::InvalidRequest);
        }
        let path = format!(
            "/v1/devices/{device_id}/services/{service_id}/{}",
            route.suffix()
        );
        self.origin.url(&path)
    }

    /// Return the MCP URL for one fixed device/service pair.
    pub fn mcp_url(&self, device_id: Uuid, service_id: Uuid) -> Result<String, CallerError> {
        self.service_url(device_id, service_id, ServiceRoute::Mcp)
    }

    /// Return the ACP URL for one fixed device/service pair.
    pub fn acp_url(&self, device_id: Uuid, service_id: Uuid) -> Result<String, CallerError> {
        self.service_url(device_id, service_id, ServiceRoute::Acp)
    }

    /// Return the filesystem URL for one fixed device/service pair.
    pub fn files_url(&self, device_id: Uuid, service_id: Uuid) -> Result<String, CallerError> {
        self.service_url(device_id, service_id, ServiceRoute::Files)
    }

    /// Return the computer-use URL for one fixed device/service pair.
    pub fn computer_url(&self, device_id: Uuid, service_id: Uuid) -> Result<String, CallerError> {
        self.service_url(device_id, service_id, ServiceRoute::Computer)
    }

    /// Call an HTTP-only proxy service selected by one exit node or group.
    pub async fn call(
        &self,
        target: Target,
        service_id: Uuid,
        request: CallRequest,
    ) -> Result<CallResponse, CallerError> {
        self.send(request.for_proxy(target, service_id)?).await
    }

    /// Call a fixed-device HTTP-forward path whose profile is selected by the
    /// service record. Protocol-specific clients can use the URL helpers and
    /// their own profile-appropriate request builder.
    pub async fn call_device(
        &self,
        device_id: Uuid,
        service_id: Uuid,
        request: CallRequest,
    ) -> Result<CallResponse, CallerError> {
        if device_id.is_nil() || service_id.is_nil() {
            return Err(CallerError::InvalidRequest);
        }
        let mut request = request;
        request.path_and_query = format!(
            "/v1/devices/{device_id}/services/{service_id}/http{}",
            request.path_and_query
        );
        self.send(request).await
    }

    /// Call the fixed-device unary echo route with a bounded body.
    pub async fn echo(
        &self,
        device_id: Uuid,
        service_id: Uuid,
        request: CallRequest,
    ) -> Result<CallResponse, CallerError> {
        if device_id.is_nil() || service_id.is_nil() {
            return Err(CallerError::InvalidRequest);
        }
        if request.method != Method::POST {
            return Err(CallerError::InvalidRequest);
        }
        let mut request = request;
        request.path_and_query = format!("/v1/devices/{device_id}/services/{service_id}/echo");
        self.send(request).await
    }

    async fn send(&self, request: CallRequest) -> Result<CallResponse, CallerError> {
        let outbound = request.prepare(
            &self.origin,
            self.config.request_body_bytes,
            Version::HTTP_11,
        )?;
        with_timeout(self.config.timeout, self.send_inner(outbound)).await
    }

    async fn send_inner(&self, request: Request<Full<Bytes>>) -> Result<CallResponse, CallerError> {
        let tls = connect_tls(&self.origin, Arc::clone(&self.tls)).await?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|_| CallerError::Transport)?;
        let _driver = AbortOnDropHandle::new(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| CallerError::Transport)?;
        collect_response(response, self.config.response_body_bytes).await
    }
}

impl CallRequest {
    fn for_proxy(mut self, target: Target, service_id: Uuid) -> Result<Self, CallerError> {
        let (selector, id) = match target {
            Target::ExitNode(id) => (EXIT_NODE_ID, id),
            Target::Group(id) => (EXIT_NODE_GROUP_ID, id),
        };
        for (name, id) in [(selector, id), (SERVICE_ID, service_id)] {
            if id.is_nil() {
                return Err(CallerError::InvalidRequest);
            }
            let mut buf = Uuid::encode_buffer();
            let value = HeaderValue::from_str(id.hyphenated().encode_lower(&mut buf))
                .map_err(|_| CallerError::InvalidRequest)?;
            self.headers.insert(HeaderName::from_static(name), value);
        }
        Ok(self)
    }

    /// Build the same authenticated request for either transport. Only
    /// the authority and connection headers depend on the wire version.
    fn prepare(
        mut self,
        origin: &Origin,
        request_limit: usize,
        version: Version,
    ) -> Result<Request<Full<Bytes>>, CallerError> {
        if self.body.len() > request_limit {
            return Err(CallerError::RequestTooLarge);
        }
        let mut uri = Uri::builder();
        match version {
            Version::HTTP_11 => {
                let host = HeaderValue::try_from(origin.authority())
                    .map_err(|_| CallerError::InvalidRequest)?;
                self.headers.insert(header::HOST, host);
                self.headers
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
            }
            Version::HTTP_2 => {
                uri = uri.scheme("https").authority(origin.authority());
            }
            _ => return Err(CallerError::InvalidRequest),
        }
        let uri = uri
            .path_and_query(self.path_and_query)
            .build()
            .map_err(|_| CallerError::InvalidRequest)?;
        for (name, credential) in [
            (header::AUTHORIZATION, self.authorization),
            (
                HeaderName::from_static(WORKLOAD_AUTHORIZATION),
                self.workload_authorization,
            ),
        ] {
            if let Some(value) = credential {
                let mut value =
                    HeaderValue::try_from(value).map_err(|_| CallerError::InvalidRequest)?;
                value.set_sensitive(true);
                self.headers.insert(name, value);
            }
        }
        self.headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from(self.body.len()));
        let mut outbound = Request::new(Full::new(self.body));
        *outbound.version_mut() = version;
        *outbound.method_mut() = self.method;
        *outbound.uri_mut() = uri;
        *outbound.headers_mut() = self.headers;
        Ok(outbound)
    }
}

/// Open one TCP/TLS connection with the supplied already-validated config.
async fn connect_tls(
    origin: &Origin,
    tls: Arc<ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, CallerError> {
    let tcp = TcpStream::connect((origin.host(), origin.port()))
        .await
        .map_err(|_| CallerError::Transport)?;
    tcp.set_nodelay(true).map_err(|_| CallerError::Transport)?;
    let server_name = if let Ok(ip) = origin.host().parse::<std::net::IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(origin.host().to_owned()).map_err(|_| CallerError::InvalidOrigin)?
    };
    TlsConnector::from(tls)
        .connect(server_name, tcp)
        .await
        .map_err(|_| CallerError::Transport)
}

/// Apply one complete caller deadline to a bounded operation.
async fn with_timeout<T, F>(duration: Duration, operation: F) -> Result<T, CallerError>
where
    F: Future<Output = Result<T, CallerError>>,
{
    tokio::time::timeout(duration, operation)
        .await
        .map_err(|_| CallerError::Timeout)?
}

fn client_config(trust: &Trust, require_hybrid: bool) -> Result<Arc<ClientConfig>, CallerError> {
    let mut roots = RootCertStore::empty();
    match trust {
        Trust::WebPki => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        Trust::CustomPem(pem) => {
            let certificates = tunnel_identity::pem::certs(&mut pem.as_slice())
                .collect::<Result<Vec<_>, io::Error>>()
                .map_err(|_| CallerError::InvalidTrust)?;
            if certificates.is_empty() {
                return Err(CallerError::InvalidTrust);
            }
            for certificate in certificates {
                roots
                    .add(certificate)
                    .map_err(|_| CallerError::InvalidTrust)?;
            }
        }
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if require_hybrid {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| CallerError::InvalidTrust)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

async fn collect_response(
    response: http::Response<Incoming>,
    response_limit: usize,
) -> Result<CallResponse, CallerError> {
    if response
        .headers()
        .get_all(header::CONTENT_LENGTH)
        .iter()
        .count()
        > 1
    {
        return Err(CallerError::InvalidResponse);
    }
    if let Some(value) = response.headers().get(header::CONTENT_LENGTH) {
        let length = value
            .to_str()
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .ok_or(CallerError::InvalidResponse)?;
        if length > response_limit {
            return Err(CallerError::ResponseTooLarge);
        }
    }
    let status = response.status();
    let headers = allowlisted_response_headers(response.headers())?;
    let body = Limited::new(response.into_body(), response_limit)
        .collect()
        .await
        .map_err(|error| {
            if error.downcast_ref::<LengthLimitError>().is_some() {
                CallerError::ResponseTooLarge
            } else {
                CallerError::Transport
            }
        })?
        .to_bytes();
    if body.len() > response_limit {
        return Err(CallerError::ResponseTooLarge);
    }
    Ok(CallResponse {
        status,
        headers,
        body,
    })
}

fn allowlisted_response_headers(source: &HeaderMap) -> Result<HeaderMap, CallerError> {
    let mut result = HeaderMap::new();
    for &name in RESPONSE_HEADERS {
        let name = HeaderName::from_static(name);
        let mut values = source.get_all(&name).iter();
        if let Some(value) = values.next() {
            if values.next().is_some() {
                return Err(CallerError::InvalidResponse);
            }
            result.insert(name, value.clone());
        }
    }
    Ok(result)
}

fn validate_path_and_query(path_and_query: &str) -> Result<(), CallerError> {
    if path_and_query.is_empty()
        || path_and_query.len() > MAX_PATH_LEN + MAX_QUERY_LEN + 1
        || path_and_query.contains('#')
    {
        return Err(CallerError::InvalidRequest);
    }
    let (path, query) = path_and_query
        .split_once('?')
        .map_or((path_and_query, ""), |(path, query)| (path, query));
    validate_proxy_path(path)?;
    let profile = proxy_policies(DEFAULT_REQUEST_BYTES, DEFAULT_RESPONSE_BYTES)
        .map_err(|_| CallerError::InvalidRequest)?;
    validate_query(query, &profile.request.query).map_err(|_| CallerError::InvalidRequest)?;
    Ok(())
}

fn valid_header_value(value: &str) -> bool {
    if value.len() > MAX_HEADER_VALUE_LEN {
        return false;
    }
    if !value
        .bytes()
        .all(|byte| byte == b'\t' || (0x20..=0x7e).contains(&byte))
    {
        return false;
    }
    !matches!(value.as_bytes().first(), Some(b' ' | b'\t'))
        && !matches!(value.as_bytes().last(), Some(b' ' | b'\t'))
}

fn validate_proxy_path(path: &str) -> Result<(), CallerError> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PATH_LEN || bytes[0] != b'/' {
        return Err(CallerError::InvalidRequest);
    }
    if bytes.get(1) == Some(&b'/') {
        return Err(CallerError::InvalidRequest);
    }
    if path == "/" {
        return Ok(());
    }
    let segments = path[1..].split('/').collect::<Vec<_>>();
    for (index, segment) in segments.iter().enumerate() {
        if segment.is_empty() && index + 1 != segments.len() {
            return Err(CallerError::InvalidRequest);
        }
        let mut decoded = Vec::with_capacity(segment.len());
        let mut offset = 0;
        let bytes = segment.as_bytes();
        while offset < bytes.len() {
            let byte = bytes[offset];
            if byte == b'%' {
                let (Some(high), Some(low)) =
                    (hex(bytes.get(offset + 1)), hex(bytes.get(offset + 2)))
                else {
                    return Err(CallerError::InvalidRequest);
                };
                let value = (high << 4) | low;
                if matches!(value, b'/' | b'\\' | b'?' | b'#' | 0 | 0x01..=0x1f | 0x7f) {
                    return Err(CallerError::InvalidRequest);
                }
                decoded.push(value);
                offset += 3;
                continue;
            }
            if !(byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)) {
                return Err(CallerError::InvalidRequest);
            }
            decoded.push(byte);
            offset += 1;
        }
        if decoded == b"." || decoded == b".." {
            return Err(CallerError::InvalidRequest);
        }
    }
    Ok(())
}

fn hex(value: Option<&u8>) -> Option<u8> {
    value.and_then(|value| match value {
        b'0'..=b'9' => Some(*value - b'0'),
        b'a'..=b'f' => Some(*value - b'a' + 10),
        b'A'..=b'F' => Some(*value - b'A' + 10),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;
    use hyper::{Response, body::Incoming, server::conn::http1, service::service_fn};
    use rcgen::{CertificateParams, KeyPair};
    use rustls::{ClientConnection, ServerConfig, ServerConnection, pki_types::CertificateDer};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn origin_and_paths_fail_closed() {
        let userinfo = "user:example-only";
        for source in [
            "http://relay.example",
            "https://relay.example/path",
            &format!("https://{userinfo}@relay.example"),
            "https://relay.example/?query=1",
            "https://relay.example:0",
            "https://relay.example:",
        ] {
            assert_eq!(
                Origin::https(source),
                Err(CallerError::InvalidOrigin),
                "{source}"
            );
        }
        for path in [
            "",
            "relative",
            "//authority/path",
            "/a//b",
            "/a/%2e%2e/b",
            "/a/%2f/b",
            "/a%2fb",
            "/a%2",
            "/a\\b",
            "/a#fragment",
            "/a?token=secret",
            "/a?%74oken=secret",
        ] {
            assert!(
                matches!(CallRequest::get(path), Err(CallerError::InvalidRequest)),
                "{path}"
            );
        }
        assert!(CallRequest::get("/safe%20path/?filter=one%20two&filter=two").is_ok());
        assert_eq!(
            Origin::https("https://relay.example:8443")
                .expect("origin")
                .url("/v1/status?detail=1")
                .expect("url"),
            "https://relay.example:8443/v1/status?detail=1"
        );
    }

    #[test]
    fn ordinary_headers_and_bounds_fail_closed() {
        let request = CallRequest::get("/")
            .expect("request")
            .with_header("Accept", "application/json")
            .expect("allowlisted header");
        assert!(request.with_header("accept", "text/plain").is_err());
        assert!(
            CallRequest::get("/")
                .expect("request")
                .with_header("accept", " leading")
                .is_err()
        );
        assert!(
            CallRequest::get("/")
                .expect("request")
                .with_header("user-agent", "synthetic")
                .is_err()
        );
        assert!(
            CallerConfig {
                request_body_bytes: 0,
                ..CallerConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            CallerConfig {
                response_body_bytes: MAX_RESPONSE_BYTES + 1,
                ..CallerConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            CallerConfig {
                timeout: MAX_TIMEOUT + Duration::from_millis(1),
                ..CallerConfig::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn debug_omits_sensitive_values() {
        let request = CallRequest::post("/echo")
            .unwrap()
            .with_bearer_token("relay-secret")
            .unwrap()
            .with_workload_authorization("Bearer workload-secret")
            .unwrap();
        let debug = format!("{request:?}");
        assert!(!debug.contains("relay-secret"));
        assert!(!debug.contains("workload-secret"));
    }

    #[test]
    fn caller_defaults_to_hybrid_preference_and_can_require_it() {
        let interoperable = client_config(&Trust::WebPki, false).expect("default TLS config");
        let interoperable_groups = &interoperable.crypto_provider().kx_groups;
        assert_eq!(
            interoperable_groups.first().map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        assert!(
            interoperable_groups
                .iter()
                .any(|group| group.name() == rustls::NamedGroup::X25519)
        );

        let strict = client_config(&Trust::WebPki, true).expect("hybrid-only TLS config");
        let strict_groups = &strict.crypto_provider().kx_groups;
        assert_eq!(strict_groups.len(), 1);
        assert_eq!(strict_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn require_hybrid_rejects_a_classical_only_tls_peer() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("ML-DSA key");
        let mut params = CertificateParams::default();
        params.subject_alt_names.push(rcgen::SanType::DnsName(
            "localhost".try_into().expect("dns"),
        ));
        let certificate = params.self_signed(&key).expect("certificate");
        let server = {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
            ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(certificate.der().to_vec())],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(
                        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
                    ),
                )
                .expect("server config")
        };
        let client = client_config(&Trust::CustomPem(certificate.pem().into_bytes()), true)
            .expect("client config");
        let mut client = ClientConnection::new(
            client,
            ServerName::try_from("localhost").expect("server name"),
        )
        .expect("client connection");
        let mut server = ServerConnection::new(Arc::new(server)).expect("server connection");
        let mut rejected = false;

        for _ in 0..16 {
            if client.wants_write() {
                let mut wire = Vec::new();
                client.write_tls(&mut wire).expect("client TLS write");
                if !wire.is_empty() {
                    let mut cursor = std::io::Cursor::new(wire);
                    while (cursor.position() as usize) < cursor.get_ref().len() {
                        server.read_tls(&mut cursor).expect("server TLS read");
                    }
                    if server.process_new_packets().is_err() {
                        rejected = true;
                        break;
                    }
                }
            }
            if server.wants_write() {
                let mut wire = Vec::new();
                server.write_tls(&mut wire).expect("server TLS write");
                if !wire.is_empty() {
                    let mut cursor = std::io::Cursor::new(wire);
                    while (cursor.position() as usize) < cursor.get_ref().len() {
                        client.read_tls(&mut cursor).expect("client TLS read");
                    }
                    if client.process_new_packets().is_err() {
                        rejected = true;
                        break;
                    }
                }
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }

        assert!(
            rejected,
            "a classical-only peer must fail the hybrid handshake"
        );
    }

    #[tokio::test]
    async fn calls_one_synthetic_https_origin_with_custom_ca() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("ML-DSA key");
        let mut params = CertificateParams::default();
        params.subject_alt_names.push(rcgen::SanType::DnsName(
            "localhost".try_into().expect("dns"),
        ));
        let certificate = params.self_signed(&key).expect("certificate");
        let server_config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate.der().to_vec())],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                key.serialize_der(),
            )),
        )
        .expect("server config");
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("listener");
        let port = listener.local_addr().expect("address").port();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let stream = acceptor.accept(stream).await.expect("tls");
            let service = service_fn(|request: Request<Incoming>| async move {
                assert_eq!(
                    request.uri().path_and_query().map(|value| value.as_str()),
                    Some("/echo?detail=1")
                );
                assert_eq!(
                    request.headers().get(EXIT_NODE_ID),
                    Some(&HeaderValue::from_static(
                        "00000000-0000-0000-0000-000000000001"
                    ))
                );
                assert_eq!(
                    request.headers().get(SERVICE_ID),
                    Some(&HeaderValue::from_static(
                        "00000000-0000-0000-0000-000000000002"
                    ))
                );
                assert_eq!(
                    request.headers().get(header::AUTHORIZATION),
                    Some(&HeaderValue::from_static("Bearer synthetic-relay-token"))
                );
                assert_eq!(
                    request.headers().get(WORKLOAD_AUTHORIZATION),
                    Some(&HeaderValue::from_static("Bearer synthetic-workload-token"))
                );
                let body = request
                    .into_body()
                    .collect()
                    .await
                    .expect("body")
                    .to_bytes();
                let response = Response::builder()
                    .status(StatusCode::CREATED)
                    .header("content-type", "application/octet-stream")
                    .body(Full::new(body))
                    .expect("response");
                Ok::<_, io::Error>(response)
            });
            http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .expect("serve");
        });
        let trust = Trust::CustomPem(certificate.pem().into_bytes());
        let caller = Caller::new(
            Origin::https(&format!("https://localhost:{port}")).expect("origin"),
            CallerConfig {
                trust,
                ..CallerConfig::default()
            },
        )
        .expect("caller");
        let request = CallRequest::post("/echo?detail=1")
            .expect("request")
            .with_bearer_token("synthetic-relay-token")
            .expect("authorization")
            .with_workload_authorization("Bearer synthetic-workload-token")
            .expect("workload authorization")
            .with_body(Bytes::from_static(b"synthetic-body"));
        let response = caller
            .call(
                Target::ExitNode(Uuid::from_u128(1)),
                Uuid::from_u128(2),
                request,
            )
            .await
            .expect("call");
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(response.body().as_ref(), b"synthetic-body");
        task.await.expect("server task");
    }
}
