//! The public side of a tunnel: HTTP in, HTTP over a tunnel stream out.
//!
//! A service sees ordinary requests for its public host name.  What the edge
//! adds is what a service reads from any proxy: who the client is and that it
//! came by https.  What a client claims about that itself is removed.

use std::{
    any::Any,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::Body,
    response::{IntoResponse, Response},
};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, header, uri::Authority,
};
use hyper_util::{
    client::legacy::{
        Client,
        connect::{Connected, Connection},
    },
    rt::{TokioExecutor, TokioIo},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use tunnel_connector::TunnelIo;
use tunnel_http_bridge::{DEFAULT_DEADLINE, PASSED_ERROR};
use uuid::Uuid;

use crate::{
    config::HttpForward,
    share::Held,
    tunnels::{HttpProxyTarget, Lost, TunnelError, Tunnels, Unanswered},
};

/// For a client to see that its service has ended an upgraded connection.
const LINGER: std::time::Duration = std::time::Duration::from_secs(10);

/// On every request that came through a public address, so that a service
/// never takes one for a local request.  The second name is T3 Code's own for
/// any server's tunnel; its releases until then read the first.
const REQUEST_ID: [&str; 2] = ["x-agent-uplink-request", "x-t3-relay-request"];

/// On an answer the relay gives in a service's place, and only there.  Named
/// twice for the same reason.
const ERROR: [&str; 2] = ["agent-uplink-error", "x-t3-relay-error"];

/// Say that a request came through a public address.  Without a usable `id` it
/// still says so.
pub fn mark_request(headers: &mut HeaderMap, id: &str) {
    let id = HeaderValue::from_str(id).unwrap_or(HeaderValue::from_static("unknown"));
    for name in REQUEST_ID {
        headers.insert(HeaderName::from_static(name), id.clone());
    }
}

/// Say that the relay answers in a service's place, and why.
pub fn mark_error(headers: &mut HeaderMap, code: &'static str) {
    for name in ERROR {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(code),
        );
    }
}

/// A service's own answer never says so.
fn unmark_error(headers: &mut HeaderMap) {
    for name in ERROR {
        headers.remove(name);
    }
}

/// What the edge did other than pass on the service's answer, by fixed names.
/// All but the last two are also what [`mark_error`] says.
const OUTCOMES: [&str; 7] = [
    "device_offline",
    "service_unreachable",
    "device_timeout",
    "busy",
    STALLED,
    "sent_again",
    "place_taken_back",
];
/// A client that kept the service waiting lost its place to somebody else.
pub const STALLED: &str = "client_stalled";
const SENT_AGAIN: usize = 5;
const TAKEN_BACK: usize = 6;
static COUNTS: [AtomicU64; OUTCOMES.len()] = [const { AtomicU64::new(0) }; OUTCOMES.len()];

fn count(outcome: usize) {
    COUNTS[outcome].fetch_add(1, Ordering::Relaxed);
}

pub fn count_stalled() {
    count(4);
}

/// An app that a machine knows came when there was no place left.
pub fn count_taken_back() {
    count(TAKEN_BACK);
}

/// How often each came about in this process, by a fixed label.
#[must_use]
pub fn outcomes() -> [(&'static str, u64); OUTCOMES.len()] {
    std::array::from_fn(|at| (OUTCOMES[at], COUNTS[at].load(Ordering::Relaxed)))
}

#[derive(Clone)]
pub struct Edge {
    tunnels: Arc<Tunnels>,
    streams: CancellationToken,
    client: Client<TunnelConnector, Body>,
    /// Opens a connection for each request and keeps none.
    fresh: Client<TunnelConnector, Body>,
}

impl Edge {
    /// Every connection ends when `streams` is cancelled.
    pub fn new(tunnels: Arc<Tunnels>, streams: CancellationToken, settings: &HttpForward) -> Self {
        let connector = TunnelConnector {
            tunnels: tunnels.clone(),
            streams: streams.clone(),
        };
        Self {
            tunnels,
            streams,
            client: Client::builder(TokioExecutor::new())
                .pool_idle_timeout(settings.idle_timeout())
                .pool_timer(hyper_util::rt::TokioTimer::new())
                .pool_max_idle_per_host(settings.idle_connections)
                .build(connector.clone()),
            fresh: Client::builder(TokioExecutor::new())
                .pool_max_idle_per_host(0)
                .build(connector),
        }
    }

    /// Send a request to the service behind a tunnel as it stands.
    pub async fn send(
        &self,
        tunnel_id: Uuid,
        request: Request<Body>,
    ) -> Result<Response, TunnelError> {
        match self.tunnels.http_proxy(tunnel_id).await {
            Some(target) => {
                let ended = self.streams.clone();
                self.send_to_proxy(target, request, (ended, None)).await
            }
            None => self.send_on_stream(tunnel_id, request).await,
        }
    }

    /// Send a request through the relay's HTTP proxy.
    ///
    /// The device may leave its relay with the request on its way.  A request
    /// without a body is then sent once more, to wherever the device is by
    /// then, if the service has not seen it or if it only reads.  Anything
    /// else the service may have acted on, and its sender is told.
    async fn send_to_proxy(
        &self,
        target: HttpProxyTarget,
        mut request: Request<Body>,
        (ended, held): (CancellationToken, Option<Arc<dyn Any + Send + Sync>>),
    ) -> Result<Response, TunnelError> {
        // Any scheme and authority of the client's are not the service's.
        let path = request.uri().path_and_query().cloned();
        *request.uri_mut() = path.map_or_else(|| Uri::from_static("/"), Uri::from);
        *request.version_mut() = http::Version::HTTP_11;
        let length = hyper::body::Body::size_hint(request.body()).exact();
        let headers = request.headers_mut();
        // This end answers it, as the relay does for its own consumers.
        headers.remove(header::EXPECT);
        if let Some(length) = length {
            headers.insert(header::CONTENT_LENGTH, length.into());
        }
        let began = Instant::now();
        let (parts, body) = request.into_parts();
        let spare = hyper::body::Body::is_end_stream(&body).then(|| parts.clone());
        let request = Request::from_parts(parts, body);
        let device = target.device_id;
        let first = self
            .tunnels
            .proxy(target, request, ended.clone(), held.clone());
        let answer = match (first.await, spare) {
            (Ok(answer), _) => answer,
            (Err(Unanswered { error, lost }), Some(spare)) if may_go_again(lost, &spare) => {
                count(SENT_AGAIN);
                tracing::debug!(
                    device_id = %device,
                    "public: the device's connection ended; the request is sent again"
                );
                let request = Request::from_parts(spare, Body::empty());
                let again = self.send_again(device, request, (ended, held));
                match timeout_at(began + CALL_DEADLINE, again).await {
                    Ok(Some(answer)) => answer,
                    // What happened first is the answer.
                    Ok(None) | Err(_) => return Err(error),
                }
            }
            (Err(Unanswered { error, .. }), _) => return Err(error),
        };
        if answer.headers().contains_key(PASSED_ERROR) {
            return Err(TunnelError::OriginUnreachable);
        }
        let ended = Box::pin(self.streams.clone().cancelled_owned());
        Ok(answer.map(|body| Body::new(UntilEnded { body, ended })))
    }

    /// The second try of a request that the proxy lost.  The device may be at
    /// a relay that does not know the proxy now.
    async fn send_again(
        &self,
        device: Uuid,
        request: Request<Body>,
        (ended, held): (CancellationToken, Option<Arc<dyn Any + Send + Sync>>),
    ) -> Option<Response> {
        match self.tunnels.http_proxy(device).await {
            Some(target) => {
                let answer = self.tunnels.proxy(target, request, ended, held);
                answer.await.ok()
            }
            // A WebSocket there needs the client's connection from the start.
            None if request.headers().contains_key(header::UPGRADE) => None,
            None => {
                let mut answer = self.send_on_stream(device, request).await.ok()?;
                // The proxy's sender would take it for the device's.
                unmark_error(answer.headers_mut());
                Some(answer)
            }
        }
    }

    /// Send a request over a connection of this edge's to the service.
    ///
    /// A service may close a connection it kept open just when the next
    /// request is on its way, and the time that takes to be seen here is the
    /// whole tunnel's.  An upgrade therefore has a connection of its own:
    /// services close one whose upgrade they refused, often without saying so.
    /// A request that is safe to repeat is sent once more on a new connection
    /// if there was no answer.  For any other the service may have acted, and
    /// its sender is told.
    async fn send_on_stream(
        &self,
        tunnel_id: Uuid,
        mut request: Request<Body>,
    ) -> Result<Response, TunnelError> {
        let path = request
            .uri()
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/"));
        // The authority names the connection pool; `Host` stays as it is.
        *request.uri_mut() = Uri::builder()
            .scheme("http")
            .authority(tunnel_id.simple().to_string())
            .path_and_query(path)
            .build()
            .map_err(|_| TunnelError::Down)?;
        *request.version_mut() = http::Version::HTTP_11;
        if request.headers().contains_key(header::UPGRADE) {
            return answered(self.fresh.request(request).await);
        }
        let again = (request.method().is_safe()
            && hyper::body::Body::is_end_stream(request.body()))
        .then(|| {
            let mut again = Request::new(Body::empty());
            *again.method_mut() = request.method().clone();
            *again.uri_mut() = request.uri().clone();
            *again.headers_mut() = request.headers().clone();
            again
        });
        match (self.client.request(request).await, again) {
            (Err(error), Some(again)) if closed_unanswered(&error) => {
                count(SENT_AGAIN);
                tracing::debug!(
                    device_id = %tunnel_id,
                    "public: the service closed the connection; the request is sent again"
                );
                match self.fresh.request(again).await {
                    // Not sent after all: what happened first is the answer.
                    Err(refused) if refusal_in(&refused).is_some() => answered(Err(error)),
                    answer => answered(answer),
                }
            }
            (answer, _) => answered(answer),
        }
    }

    /// Forward a client's request, upgrades included.  `held` is given back
    /// when the exchange is over.
    pub async fn forward(
        &self,
        tunnel_id: Uuid,
        public_host: &str,
        mut request: Request<Body>,
        client: IpAddr,
        trace_id: &str,
        mut held: Held,
    ) -> Response {
        let exchange = held.exchange(&mut request);
        let answer = tokio::select! {
            biased;
            () = exchange.has_to_leave() => None,
            answer = self
                .forward_held(tunnel_id, public_host, request, client, trace_id, held) =>
            {
                Some(answer)
            }
        };
        match answer {
            Some(answer) if !answer.headers().contains_key(ERROR[0]) => answer,
            // One that had to leave did not get to the service whole.
            answer => exchange
                .told()
                .or(answer)
                .unwrap_or_else(|| unavailable(TunnelError::Busy)),
        }
    }

    async fn forward_held(
        &self,
        tunnel_id: Uuid,
        public_host: &str,
        mut request: Request<Body>,
        client: IpAddr,
        trace_id: &str,
        held: Held,
    ) -> Response {
        let upgrade = upgrade_protocol(request.headers());
        sanitize(request.headers_mut());
        let headers = request.headers_mut();
        if let Ok(address) = HeaderValue::try_from(client.to_canonical().to_string()) {
            headers.insert("x-forwarded-for", address);
        }
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        // The name that was routed, not what the client wrote beside it: a
        // service may check what a client signed against this.
        if let Ok(host) = HeaderValue::try_from(public_host) {
            headers.insert("x-forwarded-host", host.clone());
            headers.insert(header::HOST, host);
        }
        mark_request(headers, trace_id);
        if let Some(target) = self.tunnels.http_proxy(tunnel_id).await {
            return self.forward_to_proxy(target, request, upgrade, held).await;
        }
        // From here on it is a byte stream: whoever asked again could be told
        // the proxy, which has no use for the upgrade that is taken here.
        let downstream = match upgrade {
            Some(protocol) => {
                headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
                headers.insert(header::UPGRADE, protocol);
                Some(hyper::upgrade::on(&mut request))
            }
            None => None,
        };
        let mut response = match self.send_on_stream(tunnel_id, request).await {
            Ok(response) => response,
            Err(error) => return unavailable(error),
        };
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            let Some(downstream) = downstream else {
                return StatusCode::BAD_GATEWAY.into_response();
            };
            let upstream = hyper::upgrade::on(&mut response);
            let opened = async move {
                let (downstream, upstream) = tokio::try_join!(downstream, upstream).ok()?;
                Some((TokioIo::new(downstream), TokioIo::new(upstream)))
            };
            tokio::spawn(carry(opened, self.streams.clone(), held));
            return response;
        }
        strip_hop_by_hop(response.headers_mut());
        unmark_error(response.headers_mut());
        held.until_sent(response)
    }

    /// [`Self::forward`] through the relay's HTTP proxy, which switches a
    /// WebSocket's connection itself.  Any other upgrade is not asked for, as
    /// by a server that does not know the protocol.
    async fn forward_to_proxy(
        &self,
        target: HttpProxyTarget,
        mut request: Request<Body>,
        upgrade: Option<HeaderValue>,
        held: Held,
    ) -> Response {
        let websocket = upgrade
            .filter(|protocol| protocol.as_bytes().eq_ignore_ascii_case(b"websocket"))
            .filter(|_| {
                target.websockets && request.headers().contains_key(header::SEC_WEBSOCKET_KEY)
            });
        let Some(protocol) = websocket else {
            let ended = self.streams.clone();
            return match self.send_to_proxy(target, request, (ended, None)).await {
                Ok(mut response) => {
                    unmark_error(response.headers_mut());
                    held.until_sent(response)
                }
                Err(error) => unavailable(error),
            };
        };
        let headers = request.headers_mut();
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, protocol);
        let ended = self.streams.child_token();
        held.ends(ended.clone());
        match self
            .send_to_proxy(target, request, (ended, Some(Arc::new(held))))
            .await
        {
            Ok(mut response) => {
                unmark_error(response.headers_mut());
                response
            }
            Err(error) => unavailable(error),
        }
    }
}

/// How long after its first try the head of an answer may come: the proxy's
/// own limit for a whole exchange.
const CALL_DEADLINE: Duration = DEFAULT_DEADLINE;

/// Whether a request without a body, whose connection to the device ended, may
/// be sent a second time.
fn may_go_again(lost: Option<Lost>, request: &http::request::Parts) -> bool {
    match lost {
        Some(Lost::Untouched) => true,
        // As on a byte stream, never an upgrade: that opens something.
        Some(Lost::Perhaps) => {
            matches!(request.method, Method::GET | Method::HEAD)
                && !request.headers.contains_key(header::UPGRADE)
        }
        None => false,
    }
}

/// The bytes of an upgraded connection, both ways.  Once the service has ended
/// it, nothing of the client's can reach it, and the place is given back: a
/// client that ignores the end keeps nobody else out.
async fn carry<C: AsyncRead + AsyncWrite, S: AsyncRead + AsyncWrite>(
    opening: impl Future<Output = Option<(C, S)>>,
    streams: CancellationToken,
    held: Held,
) {
    // Either socket can still be waiting for its upgrade when the place
    // is taken back or the tenant closes its streams.
    let ready = tokio::select! {
        biased;
        () = streams.cancelled() => return,
        () = held.has_to_leave() => return,
        ready = opening => ready,
    };
    let Some((client, service)) = ready else {
        return;
    };
    let (mut from_client, mut to_client) = tokio::io::split(client);
    {
        let (mut from_service, mut to_service) = tokio::io::split(service);
        let up = async {
            tokio::io::copy(&mut from_client, &mut to_service).await?;
            to_service.shutdown().await
        };
        let down = async {
            tokio::io::copy(&mut from_service, &mut to_client).await?;
            to_client.shutdown().await
        };
        let (mut up, mut down) = (std::pin::pin!(up), std::pin::pin!(down));
        // A client can finish sending while its answer is blocked. A full
        // copy buffer prevents another read from noticing tenant shutdown.
        let transfer = async {
            tokio::select! {
                ended = &mut down => ended,
                ended = &mut up => match ended {
                    Ok(()) => down.await,
                    broken => broken,
                },
            }
        };
        let ended = tokio::select! {
            biased;
            () = streams.cancelled() => return,
            () = held.has_to_leave() => return,
            ended = transfer => ended,
        };
        if ended.is_err() {
            return;
        }
    }
    drop(held);
    // Unread bytes would reset the connection, and the end of what the client
    // was sent could be lost on its way.
    let mut unread = vec![0; 16 * 1024];
    let rest = async { while matches!(from_client.read(&mut unread).await, Ok(1..)) {} };
    let _ = tokio::time::timeout(LINGER, rest).await;
}

/// A body that is cut off when the tenant's streams end.
struct UntilEnded {
    body: Body,
    ended: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl hyper::body::Body for UntilEnded {
    type Data = bytes::Bytes;
    type Error = axum::BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<bytes::Bytes>, axum::BoxError>>> {
        if self.ended.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err("the tenant's streams ended".into())));
        }
        Pin::new(&mut self.body)
            .poll_frame(cx)
            .map(|frame| frame.map(|frame| frame.map_err(Into::into)))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// The answer in place of a service that cannot be reached.
pub fn unavailable(error: TunnelError) -> Response {
    let (status, code) = match error {
        TunnelError::Down => (StatusCode::SERVICE_UNAVAILABLE, 0),
        TunnelError::OriginUnreachable => (StatusCode::BAD_GATEWAY, 1),
        TunnelError::Timeout => (StatusCode::GATEWAY_TIMEOUT, 2),
        TunnelError::Busy => (StatusCode::SERVICE_UNAVAILABLE, 3),
    };
    count(code);
    let mut response = (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=UTF-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        format!("{error}\n"),
    )
        .into_response();
    let headers = response.headers_mut();
    mark_error(headers, OUTCOMES[code]);
    if error == TunnelError::Busy {
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    }
    response
}

fn answered(
    answer: Result<http::Response<hyper::body::Incoming>, hyper_util::client::legacy::Error>,
) -> Result<Response, TunnelError> {
    answer
        .map(|response| response.map(Body::new))
        .map_err(|error| tunnel_error(&error))
}

fn tunnel_error(error: &(dyn std::error::Error + 'static)) -> TunnelError {
    // Without a refusal the stream opened, and the service closed it without
    // an HTTP answer.
    refusal_in(error).unwrap_or(TunnelError::OriginUnreachable)
}

/// Whether a service closed a connection it had answered on before, without a
/// byte for this request.  It closed the connection as idle, or after what it
/// answered last, and most likely never saw the request.  An error alone does
/// not tell: it is the same after a part of an answer.
fn closed_unanswered(error: &hyper_util::client::legacy::Error) -> bool {
    let mut extras = http::Extensions::new();
    if let Some(connection) = error.connect_info() {
        connection.get_extras(&mut extras);
    }
    refusal_in(error).is_none()
        && extras
            .get::<UnansweredLater>()
            .is_some_and(|unanswered| unanswered.0.load(Ordering::Acquire))
}

/// Why no stream could be opened, if that is what went wrong.
fn refusal_in(error: &(dyn std::error::Error + 'static)) -> Option<TunnelError> {
    let mut source = Some(error);
    while let Some(error) = source {
        if let Some(tunnel) = error.downcast_ref::<TunnelError>() {
            return Some(*tunnel);
        }
        // An I/O error's `source` leaves out the error it holds.
        source = match error.downcast_ref::<std::io::Error>() {
            Some(error) => error.get_ref().map(|error| error as _),
            None => error.source(),
        };
    }
    None
}

fn upgrade_protocol(headers: &HeaderMap) -> Option<HeaderValue> {
    let asked = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
    asked.then(|| headers.get(header::UPGRADE).cloned())?
}

/// Headers in which some server in front of a service says who connects.
/// Only this one says it here, so nobody else's claim may arrive.
const CLIENT_ADDRESS_HEADERS: [&str; 5] = [
    "forwarded",
    "x-real-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "cf-connecting-ipv6",
];

/// Whether a header claims what only this relay may say.
#[must_use]
pub fn is_relays_own(name: &str) -> bool {
    name.starts_with("x-agent-uplink-")
        || REQUEST_ID.contains(&name)
        || ERROR.contains(&name)
        || name.starts_with("x-forwarded-")
        || CLIENT_ADDRESS_HEADERS.contains(&name)
}

/// Remove what only a proxy may say.
fn sanitize(headers: &mut HeaderMap) {
    strip_hop_by_hop(headers);
    let claimed: Vec<HeaderName> = headers
        .keys()
        .filter(|name| is_relays_own(name.as_str()))
        .cloned()
        .collect();
    for name in claimed {
        headers.remove(name);
    }
}

pub fn strip_hop_by_hop(headers: &mut HeaderMap) {
    mesh_http::strip_connection_headers(headers);
    headers.remove(header::PROXY_AUTHENTICATE);
    headers.remove(header::PROXY_AUTHORIZATION);
}

#[derive(Clone)]
struct TunnelConnector {
    tunnels: Arc<Tunnels>,
    streams: CancellationToken,
}

impl tower::Service<Uri> for TunnelConnector {
    type Response = TokioIo<TunnelConnection>;
    type Error = TunnelError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, TunnelError>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), TunnelError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let Self { tunnels, streams } = self.clone();
        Box::pin(async move {
            let id = uri
                .authority()
                .map(Authority::host)
                .and_then(|host| host.parse().ok())
                .ok_or(TunnelError::Down)?;
            Ok(TokioIo::new(TunnelConnection {
                io: tunnels.open_ahead(id),
                line: Line::New,
                unanswered_later: UnansweredLater::default(),
                ended: Box::pin(streams.cancelled_owned()),
            }))
        })
    }
}

/// Where a connection to a service is in its requests, as far as the bytes
/// on it tell.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Line {
    /// Nothing was written yet.
    New,
    /// The first request is being written.
    FirstWriting,
    /// The first request is written, and no byte of an answer has come.
    FirstSent,
    /// Bytes came before the request was written.
    Early,
    /// Bytes of an answer have come.
    Answered,
    /// A later request is being written, and no byte has come since.
    LaterWriting,
    /// A later request is written, and no byte of an answer has come.
    LaterSent,
}

#[derive(Clone, Copy, Debug)]
enum LineEvent {
    Wrote,
    Flushed,
    Read,
}

impl Line {
    const fn next(self, event: LineEvent) -> Self {
        match (self, event) {
            (Self::New | Self::FirstSent, LineEvent::Wrote) => Self::FirstWriting,
            (Self::Answered | Self::LaterSent, LineEvent::Wrote) => Self::LaterWriting,
            (Self::FirstWriting, LineEvent::Flushed) => Self::FirstSent,
            (Self::LaterWriting, LineEvent::Flushed) => Self::LaterSent,
            (Self::Early, LineEvent::Flushed)
            | (Self::FirstSent | Self::LaterSent, LineEvent::Read) => Self::Answered,
            (Self::FirstWriting | Self::LaterWriting, LineEvent::Read) => Self::Early,
            (state, _) => state,
        }
    }

    /// The service answered on this connection before, and nothing has come
    /// for the request that is on it now.
    const fn unanswered_later(self) -> bool {
        matches!(self, Self::LaterWriting | Self::LaterSent)
    }
}

/// [`Line::unanswered_later`] of a connection, for whoever sent the request.
/// Only the connection writes it.
#[derive(Clone, Default)]
struct UnansweredLater(Arc<AtomicBool>);

struct TunnelConnection {
    io: TunnelIo,
    line: Line,
    unanswered_later: UnansweredLater,
    ended: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl TunnelConnection {
    fn saw(&mut self, event: LineEvent) {
        self.line = self.line.next(event);
        self.unanswered_later
            .0
            .store(self.line.unanswered_later(), Ordering::Release);
    }
}

impl Connection for TunnelConnection {
    fn connected(&self) -> Connected {
        Connected::new().extra(self.unanswered_later.clone())
    }
}

impl tokio::io::AsyncRead for TunnelConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // Both ways of an HTTP exchange or a WebSocket hang on this one.
        if self.ended.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(std::io::ErrorKind::ConnectionAborted.into()));
        }
        let before = buf.filled().len();
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.saw(LineEvent::Read);
        }
        read
    }
}

impl tokio::io::AsyncWrite for TunnelConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let wrote = Pin::new(&mut self.io).poll_write(cx, buf);
        if matches!(wrote, Poll::Ready(Ok(bytes)) if bytes > 0) {
            self.saw(LineEvent::Wrote);
        }
        wrote
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let flushed = Pin::new(&mut self.io).poll_flush(cx);
        if matches!(flushed, Poll::Ready(Ok(()))) {
            self.saw(LineEvent::Flushed);
        }
        flushed
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn tenant_shutdown_interrupts_an_upgrade_with_a_full_copy_buffer() {
        use futures_util::FutureExt as _;
        use tunnel_connector::write_channel;

        let shares = crate::share::Shares::new(1, 1);
        let id = Uuid::from_u128(1);
        let place = || shares.stream([192, 0, 2, 1].into(), id, "ann", id);
        let mut held = place().unwrap();
        let _exchange = held.exchange(&mut Request::new(Body::empty()));
        let streams = CancellationToken::new();
        let (mut client, downstream) = tokio::io::duplex(1);
        client.shutdown().await.unwrap();
        let (reply, body) = write_channel();
        let (upload, _request) = write_channel();
        let upstream = TunnelConnection {
            io: TunnelIo::new(body, upload),
            line: Line::Answered,
            unanswered_later: UnansweredLater::default(),
            ended: Box::pin(streams.clone().cancelled_owned()),
        };
        // Fill the copy buffer. It cannot ask the tunnel for more until
        // this client reads again, even when the tenant wakes it up.
        reply
            .try_send(bytes::Bytes::from(vec![0; 32 * 1024]))
            .unwrap();
        let opening = std::future::ready(Some((downstream, upstream)));
        let mut carrying = std::pin::pin!(carry(opening, streams.clone(), held));
        assert!(carrying.as_mut().now_or_never().is_none());
        assert_eq!(reply.capacity(), reply.max_capacity());
        assert!(place().is_none());

        streams.cancel();
        tokio::time::timeout(Duration::from_secs(1), carrying)
            .await
            .expect("a blocked client cannot keep the tenant's stream alive");
        assert!(reply.is_closed());
        assert!(place().is_some());
    }

    async fn check_pending_upgrade(evicted: bool) {
        use crate::exchange::Why;
        use futures_util::FutureExt as _;
        use tokio::io::DuplexStream;

        let shares = crate::share::Shares::new(1, 1);
        let id = Uuid::from_u128(1);
        let place = || shares.stream([192, 0, 2, 1].into(), id, "ann", id);
        let mut held = place().unwrap();
        let exchange = held.exchange(&mut Request::new(Body::empty()));
        let streams = CancellationToken::new();
        let (mut peer, first) = tokio::io::duplex(1);
        let opening = async move {
            let second = std::future::pending::<DuplexStream>().await;
            Some((first, second))
        };
        let mut carrying = std::pin::pin!(carry(opening, streams.clone(), held));
        assert!(carrying.as_mut().now_or_never().is_none());
        assert!(place().is_none());
        assert!(peer.read(&mut [0]).now_or_never().is_none());

        if evicted {
            exchange.end(Why::TakenBack);
        } else {
            streams.cancel();
        }
        tokio::time::timeout(Duration::from_secs(1), carrying)
            .await
            .expect("a pending upgrade must give its place back");
        assert!(place().is_some());
        assert_eq!(peer.read(&mut [0]).now_or_never().unwrap().unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_upgrade_can_end_before_both_sockets_arrive() {
        check_pending_upgrade(true).await;
    }

    #[tokio::test(start_paused = true)]
    async fn tenant_shutdown_interrupts_an_upgrade_still_opening() {
        check_pending_upgrade(false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_evicted_upgrade_stops_after_the_client_half_closes() {
        use crate::{exchange::Why, share::Shares};
        use futures_util::FutureExt as _;

        let shares = Shares::new(1, 1);
        let id = Uuid::from_u128(1);
        let place = || shares.stream([192, 0, 2, 1].into(), id, "ann", id);
        let mut held = place().unwrap();
        let exchange = held.exchange(&mut Request::new(Body::empty()));
        let (mut client, downstream) = tokio::io::duplex(1);
        let (upstream, mut service) = tokio::io::duplex(2);
        client.shutdown().await.unwrap();
        // One byte fits. The rest stays stuck behind the slow reader.
        service.write_all(b"ab").await.unwrap();
        let mut carrying = std::pin::pin!(carry(
            std::future::ready(Some((downstream, upstream))),
            CancellationToken::new(),
            held
        ));
        assert!(carrying.as_mut().now_or_never().is_none());
        assert_eq!(service.read(&mut [0]).now_or_never().unwrap().unwrap(), 0);
        assert!(place().is_none());

        exchange.end(Why::TakenBack);
        tokio::time::timeout(Duration::from_secs(1), carrying)
            .await
            .expect("eviction must interrupt the blocked download");
        assert!(place().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_half_closed_upgrade_still_delivers_the_complete_answer() {
        let shares = crate::share::Shares::new(1, 1);
        let id = Uuid::from_u128(1);
        let place = || shares.stream([192, 0, 2, 1].into(), id, "ann", id);
        let mut held = place().unwrap();
        let _exchange = held.exchange(&mut Request::new(Body::empty()));
        let (mut client, downstream) = tokio::io::duplex(1);
        let (upstream, mut service) = tokio::io::duplex(1);
        let send = async {
            client.shutdown().await.unwrap();
            assert_eq!(service.read(&mut [0]).await.unwrap(), 0);
            assert!(place().is_none());
            service.write_all(b"a").await.unwrap();
            service.shutdown().await.unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            assert_eq!(answer, b"a");
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(
                carry(
                    std::future::ready(Some((downstream, upstream))),
                    CancellationToken::new(),
                    held
                ),
                send
            );
        })
        .await
        .unwrap();
        assert!(place().is_some());
    }

    #[test]
    fn only_a_reused_connection_without_an_answer_allows_a_repeat() {
        use Line::{Answered, Early, FirstSent, FirstWriting, LaterSent, LaterWriting, New};
        use LineEvent::{Flushed, Read, Wrote};
        let table = [
            (New, [FirstWriting, New, New]),
            (FirstWriting, [FirstWriting, FirstSent, Early]),
            (FirstSent, [FirstWriting, FirstSent, Answered]),
            (Early, [Early, Answered, Early]),
            (Answered, [LaterWriting, Answered, Answered]),
            (LaterWriting, [LaterWriting, LaterSent, Early]),
            (LaterSent, [LaterWriting, LaterSent, Answered]),
        ];
        for (from, to) in table {
            for (event, to) in [Wrote, Flushed, Read].into_iter().zip(to) {
                assert_eq!(from.next(event), to, "{from:?} {event:?}");
            }
            assert_eq!(
                from.unanswered_later(),
                matches!(from, LaterWriting | LaterSent)
            );
        }
    }

    #[test]
    fn only_what_the_service_has_not_acted_on_goes_again() {
        let ask = |method, upgrade: bool| {
            let mut request = Request::builder().method(method);
            if upgrade {
                request = request.header(header::UPGRADE, "websocket");
            }
            request.body(()).expect("a request").into_parts().0
        };
        for (method, upgrade, perhaps) in [
            (Method::GET, false, true),
            (Method::HEAD, false, true),
            (Method::GET, true, false),
            (Method::POST, false, false),
            (Method::DELETE, false, false),
        ] {
            let request = ask(method, upgrade);
            assert!(may_go_again(Some(Lost::Untouched), &request));
            assert_eq!(may_go_again(Some(Lost::Perhaps), &request), perhaps);
            assert!(!may_go_again(None, &request));
        }
    }

    #[test]
    fn a_client_cannot_speak_for_the_proxy() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("x-forwarded-for", "100.64.0.1"),
            ("x-agent-uplink-request", "x"),
            ("x-t3-relay-request", "x"),
            ("x-t3-relay-error", "busy"),
            ("forwarded", "for=127.0.0.1"),
            ("connection", "keep-alive, x-secret"),
            ("x-secret", "1"),
            ("proxy-authenticate", "test"),
            ("proxy-authorization", "test"),
            ("authorization", "DPoP t"),
        ] {
            headers.append(name, HeaderValue::from_static(value));
        }
        sanitize(&mut headers);
        assert_eq!(headers.len(), 1);
        assert!(headers.contains_key("authorization"));
    }

    #[test]
    fn an_upgrade_needs_both_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        assert!(upgrade_protocol(&headers).is_none());
        headers.insert(
            "connection",
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        assert_eq!(upgrade_protocol(&headers).unwrap(), "websocket");
    }
}
