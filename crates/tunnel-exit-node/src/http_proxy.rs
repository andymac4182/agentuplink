//! Device-side fixed-origin HTTP proxy export.
//!
//! The relay authenticates and admits an `http-forward/1` exchange before it
//! reaches this module.  The device export then forwards the exchange to one
//! configured origin or to a bounded active-active pool.  The destination is
//! deliberately configuration-only: no request header can select a host,
//! scheme, port, or path prefix.

mod destination;
mod idle;
#[cfg(test)]
mod reuse_tests;

use std::net::SocketAddr;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Request, Response, Uri, Version};
use http_body_util::BodyExt;
use hyper::body::{Body as _, Incoming};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tunnel_http_bridge::{
    BridgeConfig, ChannelBody, DEFAULT_BODY_QUEUE, HandlerCancellation, PASSED_ERROR, websocket,
};
use tunnel_http_forward::proxy::{
    DEFAULT_REQUEST_BYTES, DEFAULT_RESPONSE_BYTES, Options, WORKLOAD_AUTHORIZATION,
    allow_workload_authorization, policies, valid_workload_authorization,
};
use tunnel_http_forward::{HeaderPolicy, Profile};

use crate::connect::{self, Opener, Places, Rules};
use crate::http_forward::{HttpBody, HttpExport, HttpHandler, HttpHandlerError, HttpHandlerFuture};
use crate::m2_runtime::HttpPoolScope;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const DESTINATION_HOST_HEADER: &str = "x-destination-host";
const DESTINATION_SCHEME_HEADER: &str = "x-destination-scheme";

/// A device-side HTTP export with one fixed upstream origin or a bounded pool.
///
/// `upstream` must be an absolute `http://` or `https://` origin with no path,
/// query, fragment, credentials, or caller-controlled destination.  A pool may
/// instead be supplied through `upstreams`; it contains two to eight distinct
/// origins of one scheme.  The destination module applies the address policy
/// before any socket is opened.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpProxyConfig {
    #[serde(default)]
    pub upstream: String,
    /// Optional active-active pool.  When non-empty, `upstream` must be empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<String>,
    /// Optional HTTP authority sent to the upstream service as `Host`.
    ///
    /// This changes only the HTTP authority. DNS resolution, TCP dialing and
    /// HTTPS certificate/SNI selection always use the configured origin(s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_header: Option<String>,
    /// Translate one validated `X-Authorization` request field to a sensitive
    /// upstream `Authorization` field.
    #[serde(default, skip_serializing_if = "is_false")]
    pub forward_authorization: bool,
    /// How many seconds an unused connection to the service is kept for the
    /// same caller, at most 60; 0 keeps none.  Without it the exit follows
    /// what the service says in `Keep-Alive`, or keeps it for two seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_idle_seconds: Option<u8>,
    /// What this service lets through beyond the defaults: WebSockets,
    /// cookies, more headers, larger bodies, longer exchanges.  The service's
    /// catalog record at the relay has to allow the same.
    #[serde(default, skip_serializing_if = "Options::is_default")]
    pub options: Options,
    /// With `options.connect`, what may be opened through this service, such
    /// as `tcp:5900` for this device (docs/connect.md).  Nothing by default.
    /// Such a service needs no `upstream`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connect_allow: Vec<String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl HttpProxyConfig {
    /// Whether the service has nobody to send HTTP requests to.
    fn only_connects(&self) -> bool {
        self.options.connect && self.upstream.is_empty() && self.upstreams.is_empty()
    }

    /// What it opens, if it does.
    fn opener(&self, places: Places) -> Result<Option<Arc<Opener>>, &'static str> {
        let rules = self.connect_allow.iter().map(|rule| rule.parse());
        let rules: Rules = rules
            .collect::<Result<_, _>>()
            .map_err(|_| "connect_allow has a rule that is not like tcp:5900 or tcp:HOST:22")?;
        if !self.options.connect {
            return match self.connect_allow.is_empty() {
                true => Ok(None),
                false => Err("connect_allow needs options.connect = true"),
            };
        }
        let (_, rules) = watch::channel(rules);
        // This library writes nothing; the relay logs every connection.
        Ok(Some(Arc::new(Opener::new(rules, places, |_| {}))))
    }

    fn carries_credentials(&self) -> bool {
        self.forward_authorization || self.options.carries_cookies()
    }

    /// Validate the fixed-origin or active-active pool configuration.
    ///
    /// # Errors
    /// Returns a stable, payload-free configuration error.
    pub fn validate(&self) -> Result<(), &'static str> {
        self.options.validate()?;
        self.validate_keep()?;
        self.opener(Places::default())?;
        if self.only_connects() {
            return Ok(());
        }
        destination::validate(self)
    }

    fn validate_keep(&self) -> Result<(), &'static str> {
        match self.keep_idle_seconds {
            Some(seconds) if seconds > idle::MAX_KEEP_SECONDS => {
                Err("http proxy keep_idle_seconds is above 60")
            }
            _ => Ok(()),
        }
    }

    /// Build the authenticated `http-forward/1` export.
    ///
    /// The returned handler owns no listener and consults no ambient proxy
    /// configuration. Each request rechecks the origin's address policy.
    /// HTTP/1 connections may be reused after complete responses within a
    /// single authenticated grant and session. Exports translating workload
    /// credentials always dial a new connection.
    ///
    /// An export made here counts its own open connections. Those that
    /// [`HttpHandlers::with_proxy_exports`](crate::HttpHandlers::with_proxy_exports)
    /// makes share one limit, as the services of a device should.
    pub fn export(&self) -> Result<HttpExport, &'static str> {
        self.export_among(Places::default())
    }

    /// The same, with its connections counted among those of `places`.
    pub(crate) fn export_among(&self, places: Places) -> Result<HttpExport, &'static str> {
        let opener = self.opener(places)?;
        if self.only_connects()
            && let Some(opener) = opener
        {
            return opener.export();
        }
        let origins = destination::pool(self)?;
        let mut profile = policies(DEFAULT_REQUEST_BYTES, DEFAULT_RESPONSE_BYTES)?;
        self.options.validate()?;
        self.validate_keep()?;
        self.options.widen(&mut profile)?;
        let copied = profile.clone();
        if self.forward_authorization {
            allow_workload_authorization(&mut profile.request)?;
        }
        let invalid = |_| "http proxy limits are invalid";
        // The handler below only passes bytes on.
        let mut bridge = BridgeConfig::default().with_handler_in_place(true);
        let mut answer_within = RESPONSE_HEAD_TIMEOUT;
        if self.options.pass_through {
            // How long an answer may take is the origin's to say.
            answer_within = tunnel_http_bridge::MAX_DEADLINE;
        }
        if let Some(seconds) = self.options.timeout_seconds {
            answer_within = Duration::from_secs(seconds.into());
            bridge = bridge.with_deadline(answer_within).map_err(invalid)?;
        }
        if self.options.websockets || self.options.pass_through || self.options.connect {
            // One set of limits serves every request of an export.  The relay
            // still ends an ordinary one at its own deadline.
            bridge = websocket::bridge_config(bridge).map_err(invalid)?;
        }
        if answer_within != RESPONSE_HEAD_TIMEOUT {
            // In place of the device's limit for every other request.
            bridge = bridge
                .with_response_head_deadline(answer_within)
                .map_err(invalid)?;
        }
        let state = Arc::new(Proxy {
            config: self.clone(),
            copied,
            answer_within,
            origins,
            next_candidate: AtomicUsize::new(0),
            idle: Arc::new(idle::Pool::default()),
        });
        let handler: Arc<dyn HttpHandler> =
            Arc::new(move |request: Request<ChannelBody>| -> HttpHandlerFuture {
                if request.method() == http::Method::CONNECT {
                    let opener = opener.clone();
                    return Box::pin(async move {
                        connect::open(&opener.ok_or(HttpHandlerError)?, request).await
                    });
                }
                let state = Arc::clone(&state);
                Box::pin(async move { serve_request(&state, request).await })
            });
        Ok(HttpExport {
            profile: Arc::new(profile),
            config: bridge,
            handler,
        })
    }
}

/// This state belongs to one export. A candidate index always names the
/// same scheme, origin authority and TLS name, even with an overridden Host.
struct Proxy {
    config: HttpProxyConfig,
    /// The headers that are copied, each way.
    copied: Profile,
    /// How long the origin may take to answer.
    answer_within: Duration,
    origins: Vec<destination::ParsedUpstream>,
    next_candidate: AtomicUsize,
    idle: Arc<idle::Pool>,
}

async fn serve_request(
    proxy: &Proxy,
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
    let cancel_on_failure = cancellation.clone().drop_guard();
    let config = &proxy.config;
    let passes = config.options.pass_through;
    let (parts, body) = request.into_parts();
    if !passes {
        reject_device_destination_headers(&parts.headers)?;
    }
    if parts.method == http::Method::CONNECT {
        return Err(HttpHandlerError);
    }
    let uri = origin_form_uri(&parts.uri)?;
    let authorization = if passes && !config.forward_authorization {
        // An ordinary header here.
        None
    } else {
        workload_authorization(&parts.headers, config.forward_authorization)?
    };
    // A binding comes only from the authorized OPEN. A caller cannot ask for
    // a connection by header. Keep credential-translating exports single use.
    let scope = parts
        .extensions
        .get::<HttpPoolScope>()
        .copied()
        .filter(|_| !config.forward_authorization);
    let origins = &proxy.origins;
    let initial = proxy.next_candidate.fetch_add(1, Ordering::Relaxed) % origins.len();
    let host = HeaderValue::from_str(
        destination::request_host(config, &origins[initial])
            .map_err(|_| HttpHandlerError)?
            .as_str(),
    )
    .map_err(|_| HttpHandlerError)?;
    let opening =
        config.options.websockets && parts.headers.contains_key(header::SEC_WEBSOCKET_KEY);
    let (body, from_consumer) = if opening {
        (ChannelBody::full(Bytes::new()), Some(body))
    } else {
        (body, None)
    };
    // A switched connection is never one for the next request.
    let scope = scope.filter(|_| !opening);
    let policy = &proxy.copied.request.headers;
    let head = parts.method == http::Method::HEAD;
    let mut request = build_upstream_request(parts, body, uri, host, authorization, policy)?;
    let mut again = Again::of(&request).filter(|_| passes && !opening);
    if opening {
        let headers = request.headers_mut();
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    for offset in 0..origins.len() {
        let index = (initial + offset) % origins.len();
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = (origins.len() - offset) as u32;
        let until = now + deadline.saturating_duration_since(now) / remaining;
        let candidate = &origins[index];
        let key = scope.map(|scope| idle::Key {
            scope,
            candidate: index,
        });
        let mut connection = tokio::select! {
            biased;
            _ = cancellation.cancelled() => return Err(HttpHandlerError),
            result = timeout_at(until, connect(proxy, candidate, key, until)) => match result {
                Ok(Ok(connection)) => connection,
                _ => continue,
            }
        };
        if config.host_header.is_none() && index != initial {
            let host = HeaderValue::from_str(candidate.authority.as_str())
                .map_err(|_| HttpHandlerError)?;
            request.headers_mut().insert(header::HOST, host);
        }
        // This is the one handoff boundary, for a fresh or reused socket.
        // Even a stale keep-alive failure here is terminal. Never try a
        // sibling or replay a request that could have reached the service,
        // but for one that is safe to repeat at a service that passes
        // requests through, when a connection that answered before closed
        // without a byte for this one.
        let received = connection.received.bytes();
        let mut answer = tokio::select! {
            biased;
            _ = cancellation.cancelled() => return Err(HttpHandlerError),
            result = tokio::time::timeout(proxy.answer_within, connection.sender.send_request(request)) => {
                result.map_err(|_| HttpHandlerError)?
            }
        };
        if answer.is_err()
            && connection.exchanges > 0
            && connection.received.bytes() == received
            && let Some(again) = again.take()
        {
            let until = Instant::now() + CONNECT_TIMEOUT;
            let retried = async {
                connection = connect(proxy, candidate, None, until).await?;
                tokio::time::timeout(
                    proxy.answer_within,
                    connection.sender.send_request(again.request()),
                )
                .await
                .map_err(|_| HttpHandlerError)
            };
            answer = tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Err(HttpHandlerError),
                // Without a connection, what happened first is the answer.
                retried = retried => retried.unwrap_or(answer),
            };
        }
        let response = match answer {
            Ok(response) => response,
            Err(_) if passes => {
                cancel_on_failure.disarm();
                read_to_end(from_consumer);
                return unreachable_origin();
            }
            Err(_) => return Err(HttpHandlerError),
        };
        let policy = &proxy.copied.response.headers;
        let response = match from_consumer {
            Some(body) if response.status() == http::StatusCode::SWITCHING_PROTOCOLS => {
                switched_to_handler(response, body, policy).await?
            }
            unused => {
                read_to_end(unused);
                let destination = key.map(|key| (Arc::clone(&proxy.idle), key));
                response_to_handler(
                    response,
                    connection,
                    destination,
                    config.keep_idle_seconds,
                    cancellation,
                    policy,
                    head,
                )?
            }
        };
        cancel_on_failure.disarm();
        return Ok(response);
    }
    if passes {
        cancel_on_failure.disarm();
        read_to_end(from_consumer);
        read_to_end(Some(request.into_body()));
        return unreachable_origin();
    }
    Err(HttpHandlerError)
}

/// Read what nobody wants, because a body that is dropped early takes the
/// answer with it.  The relay ends one of a WebSocket once it has the answer.
fn read_to_end(body: Option<ChannelBody>) {
    if let Some(mut body) = body {
        tokio::spawn(async move { while let Some(Ok(_)) = body.frame().await {} });
    }
}

fn has_no_body(body: &ChannelBody) -> bool {
    body.is_end_stream() || body.size_hint().exact() == Some(0)
}

/// A request that is safe to send twice, without its body, which it has not.
struct Again(http::Method, Uri, HeaderMap);

impl Again {
    fn of(request: &Request<ChannelBody>) -> Option<Self> {
        (request.method().is_safe() && has_no_body(request.body())).then(|| {
            Self(
                request.method().clone(),
                request.uri().clone(),
                request.headers().clone(),
            )
        })
    }

    fn request(self) -> Request<ChannelBody> {
        let mut request = Request::new(ChannelBody::full(Bytes::new()));
        (*request.method_mut(), *request.uri_mut()) = (self.0, self.1);
        *request.headers_mut() = self.2;
        request
    }
}

/// The answer in place of an origin that does not accept, or that closed the
/// connection without one.  Only a service that passes requests through gives
/// it, and it never passes the header on from an origin.
fn unreachable_origin() -> Result<Response<HttpBody>, HttpHandlerError> {
    let body = http_body_util::Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed();
    Response::builder()
        .status(http::StatusCode::BAD_GATEWAY)
        .header(PASSED_ERROR, "service_unreachable")
        .body(body)
        .map_err(|_| HttpHandlerError)
}

async fn connect(
    proxy: &Proxy,
    candidate: &destination::ParsedUpstream,
    key: Option<idle::Key>,
    deadline: Instant,
) -> Result<idle::Connection, HttpHandlerError> {
    let approved = destination::approve(&proxy.config, candidate, deadline).await?;
    if let Some(key) = key
        && let Some(connection) = proxy.idle.take(key, &approved)
    {
        return Ok(connection);
    }
    let (tcp, address) = approved.dial(deadline).await?;
    if candidate.scheme == "https" {
        let name = server_name(&candidate.host)?;
        let tls = TlsConnector::from(client_config())
            .connect(name, tcp)
            .await
            .map_err(|_| HttpHandlerError)?;
        prepare_upstream(tls, address).await
    } else {
        prepare_upstream(tcp, address).await
    }
}

fn build_upstream_request(
    parts: http::request::Parts,
    body: ChannelBody,
    uri: Uri,
    host: HeaderValue,
    authorization: Option<HeaderValue>,
    policy: &HeaderPolicy,
) -> Result<Request<ChannelBody>, HttpHandlerError> {
    let mut headers = HeaderMap::new();
    for (name, value) in &parts.headers {
        if is_rejected_request_header(name)
            && !(policy.passes_through() && name == header::CONTENT_ENCODING)
        {
            return Err(HttpHandlerError);
        }
        if !policy.allows(name.as_str())
            || (authorization.is_some() && name == WORKLOAD_AUTHORIZATION)
        {
            // This includes all credentials, routing metadata, hop-by-hop
            // fields, and relay-only control fields.  Nothing is copied to
            // the fixed-origin service unless it is explicitly allowlisted.
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    // The backend must see the configured origin, never a consumer-supplied
    // Host or an authority from the request target.  `host` may be an
    // explicitly configured Envoy authority, but it never controls dialing.
    headers.insert(header::HOST, host);
    if let Some(authorization) = authorization {
        headers.insert(header::AUTHORIZATION, authorization);
    }

    let mut request = Request::from_parts(parts, body);
    *request.uri_mut() = uri;
    *request.version_mut() = Version::HTTP_11;
    *request.headers_mut() = headers;
    request.extensions_mut().clear();
    Ok(request)
}

fn workload_authorization(
    headers: &HeaderMap,
    enabled: bool,
) -> Result<Option<HeaderValue>, HttpHandlerError> {
    let mut values = headers.get_all(WORKLOAD_AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() || !enabled {
        return Err(HttpHandlerError);
    }
    let value = value.to_str().map_err(|_| HttpHandlerError)?;
    if !valid_workload_authorization(value) {
        return Err(HttpHandlerError);
    }
    let mut authorization = HeaderValue::from_str(value).map_err(|_| HttpHandlerError)?;
    authorization.set_sensitive(true);
    Ok(Some(authorization))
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

async fn prepare_upstream<S>(
    stream: S,
    address: SocketAddr,
) -> Result<idle::Connection, HttpHandlerError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let received = idle::Received::default();
    let (mut sender, connection) = http1::handshake(TokioIo::new(received.on(stream)))
        .await
        .map_err(|_| HttpHandlerError)?;
    let driver = AbortOnDropHandle::new(tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    }));
    sender.ready().await.map_err(|_| HttpHandlerError)?;
    Ok(idle::Connection {
        sender,
        address,
        driver,
        created: Instant::now(),
        exchanges: 0,
        received,
    })
}

/// The origin switched: from here on the two bodies of the exchange are the
/// two directions of its connection.
async fn switched_to_handler(
    mut response: Response<Incoming>,
    from_consumer: ChannelBody,
    policy: &HeaderPolicy,
) -> Result<Response<HttpBody>, HttpHandlerError> {
    if !websocket::switches(response.headers())
        || !response
            .headers()
            .contains_key(header::SEC_WEBSOCKET_ACCEPT)
    {
        return Err(HttpHandlerError);
    }
    let headers = copied_headers(response.headers(), policy);
    let connection = hyper::upgrade::on(&mut response)
        .await
        .map_err(|_| HttpHandlerError)?;
    let (to_consumer, body) = ChannelBody::channel(DEFAULT_BODY_QUEUE, None, None);
    tokio::spawn(websocket::splice(
        TokioIo::new(connection),
        to_consumer,
        from_consumer,
    ));
    let body = body
        .map_err(|error| Box::new(error) as Box<dyn std::error::Error + Send + Sync>)
        .boxed();
    let mut response = Response::new(body);
    *response.headers_mut() = headers;
    Ok(response)
}

fn copied_headers(headers: &HeaderMap, policy: &HeaderPolicy) -> HeaderMap {
    let nominated = |name: &HeaderName| {
        headers.get_all(header::CONNECTION).iter().any(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case(name.as_str()))
            })
        })
    };
    headers
        .iter()
        .filter(|(name, _)| policy.allows(name.as_str()))
        .filter(|(name, _)| {
            !policy.passes_through() || (!nominated(name) && name.as_str() != PASSED_ERROR)
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .fold(HeaderMap::new(), |mut copied, (name, value)| {
            copied.append(name, value);
            copied
        })
}

fn response_to_handler(
    response: Response<Incoming>,
    connection: idle::Connection,
    destination: Option<(Arc<idle::Pool>, idle::Key)>,
    keep_idle_seconds: Option<u8>,
    cancellation: CancellationToken,
    policy: &HeaderPolicy,
    head: bool,
) -> Result<Response<HttpBody>, HttpHandlerError> {
    let (parts, body) = response.into_parts();
    // Hyper has already consumed the HTTP/1 message framing. Never forward
    // it or fields nominated by Connection. In particular, ordinary chunked
    // responses and Connection: close are valid on the upstream leg.
    // A service that passes answers through leaves out what belongs to the
    // connection; any other refuses an answer that relies on it.
    let passes = policy.passes_through();
    if parts.status.is_informational()
        || !(passes || valid_response_headers(&parts.headers, policy))
    {
        return Err(HttpHandlerError);
    }

    let mut headers = copied_headers(&parts.headers, policy);
    // Only a connection that switched has this one, and this one did not.
    headers.remove(header::SEC_WEBSOCKET_ACCEPT);
    if passes
        && (head || parts.status == http::StatusCode::NOT_MODIFIED)
        && let Some(length) = parts.headers.get(header::CONTENT_LENGTH)
    {
        // The size of what a GET would have got.
        headers.insert(header::CONTENT_LENGTH, length.clone());
    }
    // Leave delimiting to hyper. Conservatively exclude connection-close,
    // close-delimited, HTTP/1.0 and nonstandard connection semantics.
    let persistent = parts.version == Version::HTTP_11
        && (parts.headers.contains_key(header::CONTENT_LENGTH)
            || parts.headers.contains_key(header::TRANSFER_ENCODING)
            || parts.status == http::StatusCode::NO_CONTENT)
        && parts
            .headers
            .get_all(header::CONNECTION)
            .iter()
            .all(|value| value.as_bytes().eq_ignore_ascii_case(b"keep-alive"));
    let body = idle::ResponseBody::new(
        body,
        connection,
        destination.filter(|_| persistent),
        idle::keep_for(keep_idle_seconds, &parts.headers),
        cancellation,
    )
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

fn valid_response_headers(headers: &HeaderMap, policy: &HeaderPolicy) -> bool {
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
                    && !policy.allows(&token.to_ascii_lowercase())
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
            ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("rustls default protocol versions are valid")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn accepts_standard_framing_and_rejects_unsupported_upstream_headers() {
        let policy = policies(1, 1).expect("profile");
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
            assert_eq!(
                valid_response_headers(&headers, &policy.response.headers),
                allowed,
                "{name}"
            );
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

    #[test]
    fn new_proxy_options_are_defaulted_and_omitted_from_serialization() {
        let config = HttpProxyConfig {
            upstream: "https://upstream.example.com".to_owned(),
            ..HttpProxyConfig::default()
        };
        let serialized = serde_json::to_string(&config).expect("serialize proxy config");
        assert_eq!(serialized, r#"{"upstream":"https://upstream.example.com"}"#);
        let parsed = serde_json::from_str::<HttpProxyConfig>(&serialized).expect("parse config");
        assert_eq!(parsed, config);
    }

    #[tokio::test]
    async fn exported_pool_handler_round_robins_across_members() {
        let first = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("first listener");
        let second = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("second listener");
        let first_address = first.local_addr().expect("first address");
        let second_address = second.local_addr().expect("second address");
        let first_server = tokio::spawn(serve_once(
            first,
            b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        ));
        let second_server = tokio::spawn(serve_once(
            second,
            b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        ));
        let config = HttpProxyConfig {
            upstreams: vec![
                format!("http://{first_address}"),
                format!("http://{second_address}"),
            ],
            ..HttpProxyConfig::default()
        };
        let export = config.export().expect("pool export");
        for path in ["/first", "/second"] {
            let response = export
                .handler
                .call(synthetic_request(path))
                .await
                .expect("pool response");
            assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
            response
                .into_body()
                .collect()
                .await
                .expect("empty response body");
        }
        let first_request = first_server.await.expect("first server");
        let second_request = second_server.await.expect("second server");
        let first_request = String::from_utf8_lossy(&first_request);
        let second_request = String::from_utf8_lossy(&second_request);
        assert!(first_request.starts_with("GET /first "));
        assert!(second_request.starts_with("GET /second "));
        assert!(first_request.contains(&format!("host: {first_address}\r\n")));
        assert!(second_request.contains(&format!("host: {second_address}\r\n")));
    }

    #[tokio::test]
    async fn pool_falls_back_only_before_request_handoff() {
        let failed = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("failed listener");
        let failed_address = failed.local_addr().expect("failed address");
        drop(failed);
        let healthy = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("healthy listener");
        let healthy_address = healthy.local_addr().expect("healthy address");
        let healthy_server = tokio::spawn(serve_once(
            healthy,
            b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        ));
        let config = HttpProxyConfig {
            upstreams: vec![
                format!("http://{failed_address}"),
                format!("http://{healthy_address}"),
            ],
            ..HttpProxyConfig::default()
        };
        let export = config.export().expect("pool export");
        let response = export
            .handler
            .call(synthetic_request("/fallback"))
            .await
            .expect("fallback response");
        assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
        response
            .into_body()
            .collect()
            .await
            .expect("empty response body");
        let request = healthy_server.await.expect("healthy server");
        assert!(String::from_utf8_lossy(&request).starts_with("GET /fallback "));
    }

    #[tokio::test]
    async fn pool_does_not_replay_after_an_http_response() {
        let first = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("first listener");
        let second = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("second listener");
        let first_address = first.local_addr().expect("first address");
        let second_address = second.local_addr().expect("second address");
        let first_server = tokio::spawn(serve_once(
            first,
            b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        ));
        let second_probe = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_millis(200), second.accept())
                .await
                .is_ok()
        });
        let config = HttpProxyConfig {
            upstreams: vec![
                format!("http://{first_address}"),
                format!("http://{second_address}"),
            ],
            ..HttpProxyConfig::default()
        };
        let export = config.export().expect("pool export");
        let response = export
            .handler
            .call(synthetic_request("/no-replay"))
            .await
            .expect("forbidden response");
        assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
        response
            .into_body()
            .collect()
            .await
            .expect("empty response body");
        assert!(!second_probe.await.expect("second probe"));
        first_server.await.expect("first server");
    }

    #[tokio::test]
    async fn pool_reports_all_candidates_down_and_honors_cancellation() {
        // Refuse TLS before HTTP handoff on both origins. Closed TCP ports
        // can take seconds to report refusal on Windows and may be reused.
        async fn refuse_tls(listener: &TcpListener) {
            let (mut stream, _) = listener.accept().await.expect("accept TLS connection");
            assert_eq!(stream.read_u8().await.expect("TLS record"), 0x16);
        }

        let first = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("first listener");
        let second = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("second listener");
        let first_address = first.local_addr().expect("first address");
        let second_address = second.local_addr().expect("second address");
        let config = HttpProxyConfig {
            upstreams: vec![
                format!("https://{first_address}"),
                format!("https://{second_address}"),
            ],
            ..HttpProxyConfig::default()
        };
        let export = config.export().expect("pool export");
        let ((), (), failed) =
            tokio::time::timeout(CONNECT_TIMEOUT + Duration::from_secs(1), async {
                tokio::join!(
                    refuse_tls(&first),
                    refuse_tls(&second),
                    export.handler.call(synthetic_request("/all-down")),
                )
            })
            .await
            .expect("all-down timeout");
        assert!(failed.is_err());

        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let mut request = synthetic_request("/cancelled");
        request
            .extensions_mut()
            .insert(HandlerCancellation(cancellation));
        let cancelled = tokio::time::timeout(Duration::from_secs(1), export.handler.call(request))
            .await
            .expect("cancelled request must not wait for a connection");
        assert!(cancelled.is_err());
    }

    #[test]
    fn workload_authorization_is_opt_in_singleton_and_sensitive() {
        let mut headers = HeaderMap::new();
        assert_eq!(workload_authorization(&headers, true).unwrap(), None);

        headers.insert(
            WORKLOAD_AUTHORIZATION,
            HeaderValue::from_static("Bearer synthetic-workload-token"),
        );
        let authorization = workload_authorization(&headers, true)
            .expect("valid workload authorization")
            .expect("translated authorization");
        assert!(authorization.is_sensitive());
        assert_eq!(
            authorization,
            HeaderValue::from_static("Bearer synthetic-workload-token")
        );

        assert!(workload_authorization(&headers, false).is_err());
        headers.append(
            WORKLOAD_AUTHORIZATION,
            HeaderValue::from_static("Bearer second-workload-token"),
        );
        assert!(workload_authorization(&headers, true).is_err());

        headers.clear();
        headers.insert(WORKLOAD_AUTHORIZATION, HeaderValue::from_static(""));
        assert!(workload_authorization(&headers, true).is_err());
    }

    #[test]
    fn translated_authorization_replaces_only_the_sensitive_upstream_field() {
        let mut incoming = HeaderMap::new();
        incoming.insert(
            WORKLOAD_AUTHORIZATION,
            HeaderValue::from_static("Bearer synthetic-workload-token"),
        );
        incoming.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("ordinary-consumer-credential"),
        );
        let authorization = workload_authorization(&incoming, true)
            .expect("valid workload authorization")
            .expect("translated authorization");
        let parts = Request::builder()
            .uri("/path")
            .body(ChannelBody::full(Bytes::new()))
            .expect("request")
            .into_parts()
            .0;
        let request = build_upstream_request(
            parts,
            ChannelBody::full(Bytes::new()),
            Uri::try_from("/path").expect("origin path"),
            HeaderValue::from_static("envoy.internal:8443"),
            Some(authorization),
            &policies(1, 1).expect("profile").request.headers,
        )
        .expect("upstream request");
        assert_eq!(
            request.headers().get(header::HOST),
            Some(&HeaderValue::from_static("envoy.internal:8443"))
        );
        assert_eq!(
            request.headers().get(header::AUTHORIZATION),
            Some(&HeaderValue::from_static("Bearer synthetic-workload-token"))
        );
        assert!(
            request
                .headers()
                .get(header::AUTHORIZATION)
                .is_some_and(HeaderValue::is_sensitive)
        );
        assert!(!request.headers().contains_key(WORKLOAD_AUTHORIZATION));
    }

    #[test]
    fn tls_server_name_stays_bound_to_upstream_when_host_is_overridden() {
        let config = HttpProxyConfig {
            upstream: "https://10.0.0.20:9443".to_owned(),
            host_header: Some("envoy.internal:443".to_owned()),
            ..HttpProxyConfig::default()
        };
        let origin = destination::pool(&config)
            .expect("upstream origin")
            .remove(0);
        let host = destination::request_host(&config, &origin).expect("HTTP host");
        assert_eq!(origin.host, "10.0.0.20");
        assert_eq!(host.as_str(), "envoy.internal:443");
        assert_eq!(
            server_name(&origin.host).expect("TLS server name").to_str(),
            "10.0.0.20"
        );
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
            ..HttpProxyConfig::default()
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
        let response = config
            .export()
            .expect("valid proxy")
            .handler
            .call(request)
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

    #[tokio::test]
    async fn forwards_opt_in_authorization_to_overridden_host_without_changing_dial() {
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
                .write_all(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n")
                .await
                .expect("write response");
            request
        });

        let config = HttpProxyConfig {
            upstream: format!("http://127.0.0.1:{port}"),
            host_header: Some("envoy.internal:8443".to_owned()),
            forward_authorization: true,
            ..HttpProxyConfig::default()
        };
        let cancellation = CancellationToken::new();
        let mut request = Request::builder()
            .method(http::Method::GET)
            .uri("/envoy")
            .header(WORKLOAD_AUTHORIZATION, "Bearer synthetic-workload-token")
            .header(header::AUTHORIZATION, "ordinary-consumer-credential")
            .body(ChannelBody::full(Bytes::new()))
            .expect("request");
        request
            .extensions_mut()
            .insert(HandlerCancellation(cancellation.clone()));
        let response = config
            .export()
            .expect("valid proxy")
            .handler
            .call(request)
            .await
            .expect("proxy response");
        assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
        let request = server.await.expect("server task");
        let request = String::from_utf8(request).expect("HTTP request");
        let lower = request.to_ascii_lowercase();
        assert!(lower.starts_with("get /envoy http/1.1\r\n"));
        assert!(lower.contains("host: envoy.internal:8443\r\n"));
        assert!(lower.contains("authorization: bearer synthetic-workload-token\r\n"));
        assert!(!lower.contains("x-authorization:"));
        assert!(!lower.contains("ordinary-consumer-credential"));
        cancellation.cancel();
    }

    #[tokio::test]
    async fn rejects_invalid_or_disabled_workload_authorization_before_dialing() {
        let config = HttpProxyConfig {
            upstream: "http://127.0.0.1:1".to_owned(),
            forward_authorization: true,
            ..HttpProxyConfig::default()
        };
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/")
            .header(WORKLOAD_AUTHORIZATION, "")
            .body(ChannelBody::full(Bytes::new()))
            .expect("request");
        assert!(
            config
                .export()
                .expect("valid proxy")
                .handler
                .call(request)
                .await
                .is_err()
        );

        let config = HttpProxyConfig {
            upstream: "http://127.0.0.1:1".to_owned(),
            ..HttpProxyConfig::default()
        };
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/")
            .header(WORKLOAD_AUTHORIZATION, "Bearer synthetic-workload-token")
            .body(ChannelBody::full(Bytes::new()))
            .expect("request");
        assert!(
            config
                .export()
                .expect("valid proxy")
                .handler
                .call(request)
                .await
                .is_err()
        );
    }

    fn synthetic_request(path: &str) -> Request<ChannelBody> {
        Request::builder()
            .method(http::Method::GET)
            .uri(path)
            .body(ChannelBody::full(Bytes::new()))
            .expect("synthetic request")
    }

    async fn serve_once(listener: TcpListener, response: &'static [u8]) -> Vec<u8> {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = socket.read(&mut buffer).await.expect("read request");
            assert!(read > 0, "upstream closed before request headers");
            request.extend_from_slice(&buffer[..read]);
            assert!(request.len() <= 8 * 1024, "request headers exceeded bound");
        }
        socket.write_all(response).await.expect("write response");
        request
    }
}
