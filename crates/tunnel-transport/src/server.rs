//! Bounded TLS acceptor and Axum connection supervisor.

use std::{sync::Arc, time::Duration};
use tunnel_rush::{Expected, HANDSHAKES};

use axum::{Extension, Router};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
    service::TowerToHyperService,
};
pub use mesh_transport::{
    ACCEPT_ERROR_BACKOFF, AcceptedSocketDiagnostics, CONNECTION_LIMIT_BODY,
    CONNECTION_LIMIT_RETRY_AFTER_MS, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_HTTP1_HEADER_READ_TIMEOUT,
    DEFAULT_MAX_CONCURRENT_HANDSHAKES, DEFAULT_MAX_HTTP1_HEADERS,
    DEFAULT_MAX_HTTP2_HEADER_LIST_BYTES, DEFAULT_MAX_HTTP2_STREAMS, DEFAULT_PRE_REQUEST_TIMEOUT,
    DEFAULT_REFUSAL_MARGIN, DEFAULT_REFUSAL_TIMEOUT, ListenerCapacity, ListenerTimeouts,
    MAX_LISTENER_CONNECTIONS, MAX_REFUSAL_BODY_BYTES, MAX_REFUSAL_MARGIN, TransportError,
    accept_error_backoff, transient_accept_error,
};
use mesh_transport::{RecordSocketDiagnostics, validate_send_buffer};
use socket2::SockRef;
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tunnel_tcp_start::{StartStream, TcpStart};

use crate::quiet_tls::{TlsAcceptor, TlsStream};

#[cfg(any(target_os = "macos", all(unix, test)))]
mod loopback;

use crate::tls::{SpkiSha256, TlsIdentity, TlsIdentityError, parse_leaf_identity};

const H2_CONNECTION_WINDOW: u32 = 1024 * 1024;

/// Receive credit for one connection on [`Http2RequestWindow::Distant`].
/// At 200 ms RTT 1 MiB allows about 5 MiB/s of request bodies, 16 MiB
/// about 80 MiB/s, which is 1,280 requests/s of 64 KiB each.
const H2_DISTANT_CONNECTION_WINDOW: u32 = 16 * 1024 * 1024;
/// Connections that may hold the larger credit at once. This caps what the
/// listener promises beyond 1 MiB each at 240 MiB. Hyper fixes the credit
/// before a request authenticates, so the bound cannot depend on the caller.
const H2_DISTANT_CONNECTIONS: usize = 16;
/// Most streams a listener may advertise with the larger credit.
const H2_DISTANT_MAX_STREAMS: u32 = 1024;
/// Response bytes one HTTP/2 stream may hold before they reach the socket.
/// A caller that stops reading keeps this much memory for each stream. Hyper's
/// default is 400 KiB.
const H2_STREAM_SEND_BUFFER: usize = 128 * 1024;

/// Initial HTTP/2 receive credit per request. `Full` and `Shared` keep total
/// connection credit at 1 MiB. This does not affect response windows.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Http2RequestWindow {
    /// Allow a single upload to use the full connection on long paths.
    #[default]
    Full,
    /// Limit a paused upload to 128 KiB so another request can make progress.
    Shared,
    /// Keep the 1 MiB request window and give a bounded number of connections
    /// 16 MiB of total credit. Later connections get `Full`. Streams beyond
    /// the advertised count wait at the caller, so the count must not exceed
    /// what the router admits: an admission refusal does not wait.
    Distant {
        /// Streams to advertise with the larger credit, at most 1,024.
        max_streams: u32,
    },
}

impl Http2RequestWindow {
    fn bytes(self) -> u32 {
        match self {
            Self::Full | Self::Distant { .. } => H2_CONNECTION_WINDOW,
            Self::Shared => H2_CONNECTION_WINDOW / 8,
        }
    }
}

/// The listener's HTTP/2 credit policy. Clones share one bounded pool.
#[derive(Clone)]
struct Http2Credit {
    window: Http2RequestWindow,
    distant: Arc<tokio::sync::Semaphore>,
}

impl From<Http2RequestWindow> for Http2Credit {
    fn from(window: Http2RequestWindow) -> Self {
        Self {
            window,
            distant: Arc::new(tokio::sync::Semaphore::new(H2_DISTANT_CONNECTIONS)),
        }
    }
}

impl Http2Credit {
    /// Choose the credit for one accepted connection. Only negotiated HTTP/2
    /// takes a slot, and an empty pool never refuses or delays a caller.
    fn connection(&self, alpn: Option<&[u8]>) -> ConnectionCredit {
        let distant = match self.window {
            Http2RequestWindow::Distant { .. } if alpn == Some(b"h2") => {
                self.distant.clone().try_acquire_owned().ok()
            }
            _ => None,
        };
        ConnectionCredit {
            request: self.window,
            distant,
        }
    }
}

/// Held until its connection ends, which returns the slot.
struct ConnectionCredit {
    request: Http2RequestWindow,
    distant: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl From<Http2RequestWindow> for ConnectionCredit {
    fn from(request: Http2RequestWindow) -> Self {
        Self {
            request,
            distant: None,
        }
    }
}

impl ConnectionCredit {
    fn window(&self) -> u32 {
        if self.distant.is_some() {
            H2_DISTANT_CONNECTION_WINDOW
        } else {
            H2_CONNECTION_WINDOW
        }
    }

    fn streams(&self) -> u32 {
        match self.request {
            Http2RequestWindow::Distant { max_streams } if self.distant.is_some() => {
                max_streams.clamp(1, H2_DISTANT_MAX_STREAMS)
            }
            _ => DEFAULT_MAX_HTTP2_STREAMS,
        }
    }
}

/// Optional configuration for accepted public TCP sockets.
///
/// The default is empty and preserves the platform's normal socket defaults.
/// A requested send buffer is applied only after `accept`, so it does not rely
/// on listener-option inheritance, which differs across supported platforms.
#[derive(Clone, Debug, Default)]
pub struct AcceptedSocketOptions {
    /// Requested accepted-socket send buffer size in bytes.
    pub send_buffer_bytes: Option<u32>,
    /// Optional bounded sample of the actual accepted-socket buffer size.
    pub diagnostics: Option<AcceptedSocketDiagnostics>,
    /// A fixed name for this listener (`consumer`, `device`) carried by its
    /// TLS refusal log lines (M6-C52). `None` logs `unnamed`. On macOS the
    /// consumer listener requests a fixed loopback send buffer unless
    /// `send_buffer_bytes` is configured. For direct loopback consumers
    /// without an HTTP/2 callback, raw TCP writes also pause briefly on
    /// `ENOBUFS` before giving up (M6-C554).
    pub listener: Option<&'static str>,
    /// The connection limit and its over-capacity refusal (M6-C153).
    pub capacity: ListenerCapacity,
    /// Connection turnover while the listener is full (M6-C193).  `None`,
    /// the default, never recycles a connection; the relay sets it on the
    /// public consumer listener only.
    pub turnover: Option<crate::ListenerTurnover>,
    /// While the listener is full, close a connection that has not shown who
    /// it is from, so that a new one gets its place (M6-C946). A verified
    /// client certificate shows it. Without one each request carries a
    /// [`crate::ConnectionStanding`], and whoever knows the caller has to say
    /// so there.
    pub strangers_make_room: bool,
    /// Stop accepting without stopping serving (E1-33).  When this token is
    /// cancelled the listening socket is closed at once, so a new connection
    /// is refused by the operating system, and every connection already
    /// accepted is served until the listener's own cancellation.  `None`,
    /// the default, accepts until that cancellation.
    pub stop_accepting: Option<CancellationToken>,
    /// The kernel's name of the congestion controller for this listener's
    /// replies. Linux only. A refusal leaves the host's own choice in place.
    pub congestion: Option<&'static str>,
    /// How each served socket starts, for the listener of long device links.
    /// The default leaves every socket alone. Connections over the limit are
    /// never touched.
    pub tcp_start: TcpStart,
}

/// An opt-in callback for an authenticated device connection that negotiated
/// HTTP/2 over the TCP listener.
///
/// The callback receives the already-established TLS stream and the identity
/// parsed from its verified device certificate.  The listener invokes it only
/// for ALPN `h2` with a `CertificateRole::Device` identity; all other
/// connections continue through the ordinary HTTP/1.1/HTTP/2 router path.
///
/// It also receives the connection's place in the listener.  A callback that
/// admits the device to a bounded pool of its own drops the place then, as a
/// WebSocket upgrade does, so that a fleet of connected devices leaves the
/// listener free for handshakes.  Until then the place bounds the connection.
pub type AuthenticatedH2 = H2Callback<tokio_rustls::server::TlsStream<StartStream>>;

/// The same handoff for a [selectable device listener](crate::DeviceTlsAcceptor).
/// The stream variant identifies the configured TLS implementation.
pub type DeviceH2 = H2Callback<TlsStream<StartStream>>;

type H2Callback<IO> = Arc<
    dyn Fn(
            IO,
            crate::TlsIdentity,
            tokio::sync::OwnedSemaphorePermit,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// A request extension proving that the listener authenticated its final
/// trusted proxy client certificate against its configured SPKI pin set.
///
/// The field and constructor are private so callers can only receive this
/// marker from [`serve_with_pinned_origin`]. The observed peer pin is carried
/// into each HTTP request so downstream middleware can bind forwarded viewer
/// evidence to the actual TLS hop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedOrigin {
    peer_spki_sha256: SpkiSha256,
    not_before: i64,
    expires_at: i64,
}

impl VerifiedOrigin {
    /// Recheck the authenticated final hop on every request, including a
    /// delayed upgrade on a connection established before certificate expiry.
    #[must_use]
    pub fn is_current_at(&self, now: std::time::SystemTime) -> bool {
        now.duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|time| i64::try_from(time.as_secs()).ok())
            .is_some_and(|now| self.not_before <= now && now < self.expires_at)
    }

    /// Return the SPKI pin of the client certificate authenticated on this
    /// request's TLS connection.
    #[must_use]
    pub fn peer_spki_sha256(&self) -> SpkiSha256 {
        self.peer_spki_sha256
    }
}

/// A pinned client of the consumer listener. Only the dedicated TLS path can
/// create this extension. It conveys no device identity or user authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedConsumerProxy {
    pin: SpkiSha256,
    not_before: i64,
    expires_at: i64,
}

impl VerifiedConsumerProxy {
    /// Public-key digest of the authenticated proxy.
    #[must_use]
    pub fn spki_sha256(&self) -> SpkiSha256 {
        self.pin
    }

    /// Start of the client certificate's validity window in Unix seconds.
    #[must_use]
    pub fn certificate_not_before(&self) -> i64 {
        self.not_before
    }

    /// Upper bound for request and stream lifetimes in Unix seconds.
    #[must_use]
    pub fn certificate_expires_at(&self) -> i64 {
        self.expires_at
    }
}

/// Resolves when `token` is cancelled; never, without one.
async fn stop_accepting_requested(token: Option<&CancellationToken>) {
    match token {
        Some(token) => token.cancelled().await,
        None => std::future::pending().await,
    }
}

/// Serve an Axum router over TLS 1.3 on a TCP listener.
///
/// The supplied [`rustls::ServerConfig`] must be constructed by
/// [`crate::load_server_config_from_pem`] or an equivalent TLS-1.3-only
/// configuration.  The helper enables HTTP/1.1 and HTTP/2 through ALPN and
/// verifies device/peer client certificates when a client CA is configured.
///
/// Every successful TLS handshake extracts the peer certificate chain from
/// the rustls connection itself.  A [`TlsIdentity`] is placed in request
/// extensions for mTLS listeners; no request header can create or replace it.
/// Consumer configs without client authentication receive no identity
/// extension and remain responsible for HTTP-layer authentication.
///
/// Handshake work is bounded by [`DEFAULT_MAX_CONCURRENT_HANDSHAKES`], and
/// cancellation stops accepting sockets then asks active HTTP/1.1 and HTTP/2
/// connections to drain before their task groups are joined.
///
/// Every connection permit is additionally bounded in time by the default
/// [`ListenerTimeouts`], so a peer that completes the TLS handshake and never
/// sends a complete request is closed and releases its permit.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    config: Arc<rustls::ServerConfig>,
    cancel: CancellationToken,
) -> Result<(), TransportError> {
    serve_with_socket_options(
        listener,
        router,
        config,
        cancel,
        AcceptedSocketOptions::default(),
    )
    .await
}

/// Serve an Axum router while applying bounded options to each accepted TCP
/// socket before its TLS task starts.
///
/// The ordinary [`serve`] entry point leaves platform socket defaults
/// unchanged.  This optioned entry point exists for narrowly scoped transport
/// fixtures and deployments that explicitly need a deterministic accepted
/// socket setting; it never changes the listener's handshake or HTTP limits.
pub async fn serve_with_socket_options(
    listener: TcpListener,
    router: Router,
    config: Arc<rustls::ServerConfig>,
    cancel: CancellationToken,
    socket_options: AcceptedSocketOptions,
) -> Result<(), TransportError> {
    serve_with_http2_window(
        listener,
        router,
        config,
        cancel,
        socket_options,
        Http2RequestWindow::Full,
    )
    .await
}

/// Like [`serve_with_socket_options`], with an explicit per-request HTTP/2
/// receive window for listeners that may pause a body before dispatch.
pub async fn serve_with_http2_window(
    listener: TcpListener,
    router: Router,
    config: Arc<rustls::ServerConfig>,
    cancel: CancellationToken,
    socket_options: AcceptedSocketOptions,
    request_window: Http2RequestWindow,
) -> Result<(), TransportError> {
    serve_with_listener_options_and_mode(
        listener,
        router,
        config.into(),
        cancel,
        socket_options,
        ListenerTimeouts::default(),
        ListenerRouteMode::Direct(None, request_window.into()),
    )
    .await
}

/// Serve an Axum router while optionally handing authenticated device HTTP/2
/// connections to a callback.
///
/// The callback is selected only after a successful TLS handshake negotiated
/// ALPN `h2` and produced a verified device identity.  An opted-in `h2`
/// connection without that identity is closed without reaching the router or
/// callback.  Capacity refusals remain on the existing bounded 503 path.
/// Connections that negotiate HTTP/1.1, listeners without a callback, and all
/// consumer connections retain [`serve_with_socket_options`] behaviour.
pub async fn serve_with_authenticated_h2(
    listener: TcpListener,
    router: Router,
    config: Arc<rustls::ServerConfig>,
    cancel: CancellationToken,
    socket_options: AcceptedSocketOptions,
    h2: Option<AuthenticatedH2>,
) -> Result<(), TransportError> {
    serve_with_listener_options_and_mode(
        listener,
        router,
        config.into(),
        cancel,
        socket_options,
        ListenerTimeouts::default(),
        ListenerRouteMode::Direct(h2.map(H2Handler::Buffered), Http2RequestWindow::Full.into()),
    )
    .await
}

/// Serve a consumer listener requiring a pinned TLS proxy. Use a TLS 1.3
/// server configuration with a dedicated client CA and mandatory mTLS.
/// After the handshake both HTTP/1 and HTTP/2 receive [`VerifiedConsumerProxy`].
/// Missing or unpinned client leaves never reach the router. Device and
/// viewer certificate authentication use separate listeners and markers.
pub async fn serve_with_pinned_consumer_proxy(
    listener: TcpListener,
    router: Router,
    config: Arc<rustls::ServerConfig>,
    cancel: CancellationToken,
    socket_options: AcceptedSocketOptions,
    request_window: Http2RequestWindow,
    pins: Arc<[SpkiSha256]>,
) -> Result<(), TransportError> {
    serve_with_listener_options_and_mode(
        listener,
        router,
        config.into(),
        cancel,
        socket_options,
        ListenerTimeouts::default(),
        ListenerRouteMode::ConsumerProxy(pins, request_window.into()),
    )
    .await
}

/// Serve a pinned CloudFront/origin mTLS listener over HTTP/1.1 only.
///
/// The TLS handshake must verify a client certificate against the supplied
/// client CA, and the leaf certificate's SPKI must match one of the one or two
/// supplied pins.  The generic edge certificate is not parsed as an Agent
/// Uplink [`TlsIdentity`], so it does not need an Agent Uplink URI SAN.  A
/// successful pinned handshake adds [`VerifiedOrigin`] to request extensions;
/// no identity is added and no request header can create the marker.
///
/// A missing peer certificate, malformed leaf, or pin mismatch closes the
/// connection before HTTP routing.  Invalid pin counts fail before the
/// listener accepts a socket.
pub async fn serve_with_pinned_origin(
    listener: TcpListener,
    router: Router,
    config: Arc<rustls::ServerConfig>,
    cancel: CancellationToken,
    socket_options: AcceptedSocketOptions,
    pins: Arc<[crate::SpkiSha256]>,
) -> Result<(), TransportError> {
    TlsAcceptor::from(config)
        .serve_with_pinned_origin(listener, router, cancel, socket_options, pins)
        .await
}

impl TlsAcceptor {
    /// Like [`serve_with_authenticated_h2`], with a [`DeviceH2`] callback
    /// that accepts either device stream variant.
    pub async fn serve_with_authenticated_h2(
        self,
        listener: TcpListener,
        router: Router,
        cancel: CancellationToken,
        socket_options: AcceptedSocketOptions,
        h2: Option<DeviceH2>,
    ) -> Result<(), TransportError> {
        serve_with_listener_options_and_mode(
            listener,
            router,
            self,
            cancel,
            socket_options,
            ListenerTimeouts::default(),
            ListenerRouteMode::Direct(h2.map(H2Handler::Device), Http2RequestWindow::Full.into()),
        )
        .await
    }

    /// Apply [`serve_with_pinned_origin`]'s pin checks on this device listener.
    pub async fn serve_with_pinned_origin(
        self,
        listener: TcpListener,
        router: Router,
        cancel: CancellationToken,
        socket_options: AcceptedSocketOptions,
        pins: Arc<[SpkiSha256]>,
    ) -> Result<(), TransportError> {
        serve_with_listener_options_and_mode(
            listener,
            router,
            self,
            cancel,
            socket_options,
            ListenerTimeouts::default(),
            ListenerRouteMode::PinnedOrigin(pins),
        )
        .await
    }
}

/// Serve an Axum router with explicit accepted-socket options and explicit
/// bounded listener deadlines.
///
/// Deployments and fixtures that need a tighter or looser pre-request bound use
/// this entry point; [`serve`] and [`serve_with_socket_options`] apply the
/// documented [`ListenerTimeouts`] defaults.  The deadlines are validated
/// before the listener accepts a socket, so an invalid value returns an error
/// and releases the listener instead of serving with an unbounded permit.
pub async fn serve_with_listener_options(
    listener: TcpListener,
    router: Router,
    config: Arc<rustls::ServerConfig>,
    cancel: CancellationToken,
    socket_options: AcceptedSocketOptions,
    timeouts: ListenerTimeouts,
) -> Result<(), TransportError> {
    serve_with_listener_options_and_mode(
        listener,
        router,
        config.into(),
        cancel,
        socket_options,
        timeouts,
        ListenerRouteMode::Direct(None, Http2RequestWindow::Full.into()),
    )
    .await
}

#[derive(Clone)]
enum H2Handler {
    Buffered(AuthenticatedH2),
    Device(DeviceH2),
}

#[derive(Clone)]
enum ListenerRouteMode {
    Direct(Option<H2Handler>, Http2Credit),
    PinnedOrigin(Arc<[SpkiSha256]>),
    ConsumerProxy(Arc<[SpkiSha256]>, Http2Credit),
}

async fn serve_with_listener_options_and_mode(
    listener: TcpListener,
    router: Router,
    acceptor: TlsAcceptor,
    cancel: CancellationToken,
    socket_options: AcceptedSocketOptions,
    timeouts: ListenerTimeouts,
    route_mode: ListenerRouteMode,
) -> Result<(), TransportError> {
    validate_send_buffer(socket_options.send_buffer_bytes)?;
    timeouts.validate()?;
    if let ListenerRouteMode::PinnedOrigin(pins) | ListenerRouteMode::ConsumerProxy(pins, _) =
        &route_mode
    {
        validate_origin_pins(pins)?;
    }
    let capacity = socket_options.capacity;
    capacity.validate()?;
    let turnover = socket_options.turnover;
    if let Some(turnover) = &turnover {
        turnover.validate()?;
    }
    let permits = Arc::new(tokio::sync::Semaphore::new(capacity.max_connections));
    let refusals = Arc::new(tokio::sync::Semaphore::new(capacity.refusal_margin));
    let second = Expected::default();
    let mut tasks = JoinSet::new();
    let child_cancel = cancel.child_token();
    let mut first_error = None;
    let listener_name = socket_options.listener.unwrap_or("unnamed");
    // M6-C193: refusals mark the listener under pressure, which is what lets
    // served connections turn their permits over.
    let pressure =
        crate::fairness::ListenerPressure::new(listener_name, socket_options.diagnostics.clone());

    // Without a refusal margin nothing over the limit is accepted.
    let makes_room = socket_options.strangers_make_room && capacity.refusal_margin > 0;
    let mut room = makes_room.then(|| {
        crate::room::Room::<(TcpStream, std::net::SocketAddr)>::new(
            capacity.max_connections,
            capacity.refusal_margin,
        )
    });

    let stop_accepting = socket_options.stop_accepting.clone();
    let tcp_start = &socket_options.tcp_start;
    let mut accepting_stopped = false;
    // One that waited in `room` hears why, if a refusal slot is free.
    let refuse = |stream| {
        let slot = refusals.clone().try_acquire_owned().ok()?;
        Some(refuse_over_limit(
            stream,
            slot,
            acceptor.clone(),
            child_cancel.child_token(),
            capacity,
            timeouts,
            listener_name,
            socket_options.diagnostics.clone(),
            pressure.clone(),
        ))
    };
    let serve = |stream: TcpStream,
                 remote_addr: std::net::SocketAddr,
                 permit,
                 placed: Option<crate::room::Placed>| {
        let routes = AuthenticatedRoutes {
            router: router.clone(),
            route_mode: route_mode.clone(),
            tcp_start: tcp_start.clone(),
        };
        let turnover = turnover.map(|policy| {
            let standing = placed.as_ref().map(|placed| placed.0.clone());
            crate::fairness::ConnectionTurnover::new(policy, pressure.clone(), standing)
        });
        let came = tokio::time::Instant::now();
        let second = second.clone();
        let acceptor = acceptor.clone();
        let cancel = child_cancel.child_token();
        async move {
            let expected = second.is_expected(remote_addr.ip());
            if expected {
                HANDSHAKES.started();
            } else if !HANDSHAKES.may_start(came, HANDSHAKE_PATIENCE).await {
                tracing::debug!(
                    peer_ipv6 = remote_addr.is_ipv6(),
                    "too busy for one more handshake"
                );
                return Ok(());
            }
            if let Some(placed) = &placed {
                placed.0.starts();
            }
            let second = (!expected).then_some(second);
            let served = serve_with_standing(
                (stream, remote_addr),
                permit,
                acceptor,
                routes,
                cancel,
                timeouts,
                listener_name,
                turnover,
                second,
                placed,
            );
            if let Err(error) = served.await {
                tracing::debug!(
                    peer_ipv6 = remote_addr.is_ipv6(),
                    ?error,
                    "TLS/HTTP connection closed"
                );
            }
            Ok::<(), TransportError>(())
        }
    };
    let mut turn = None;
    loop {
        // Only on a listener that makes room: the connections that wait for a
        // place are here, and not in tasks of their own.
        if let (Some(turn), Some(room)) = (turn.take(), &mut room) {
            let refused = match turn {
                Turn::Free(permit) => {
                    if let Some(((stream, remote_addr), placed)) = room.next() {
                        pressure.record_handoff();
                        tasks.spawn(serve(stream, remote_addr, permit, Some(placed)));
                    }
                    None
                }
                Turn::Due => room.due(&pressure, refusals.available_permits() > 0),
            };
            if let Some(answer) = refused.and_then(|(stream, _)| refuse(stream)) {
                tasks.spawn(answer);
            }
            continue;
        }
        // M6-C153: take a slot before accepting.  While neither a connection
        // permit nor a refusal slot is free the listener does not accept, so
        // the kernel listen backlog holds the connection; an accepted socket
        // is never dropped unanswered.
        let slot = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            () = stop_accepting_requested(stop_accepting.as_ref()) => {
                accepting_stopped = true;
                break;
            }
            Some(result) = tasks.join_next() => {
                if let Err(error) = joined_result(result) {
                    first_error = Some(error);
                    break;
                }
                continue;
            }
            next = next_turn(room.as_ref(), &permits, &refusals) => {
                turn = Some(next);
                continue;
            }
            slot = next_slot(&permits, &refusals, room.as_ref()) => slot,
        };
        let Some(slot) = slot else { break };
        let (stream, remote_addr) = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            () = stop_accepting_requested(stop_accepting.as_ref()) => {
                accepting_stopped = true;
                break;
            }
            Some(result) = tasks.join_next() => {
                // The slot is released and taken again on the next pass.
                if let Err(error) = joined_result(result) {
                    first_error = Some(error);
                    break;
                }
                continue;
            }
            next = next_turn(room.as_ref(), &permits, &refusals) => {
                turn = Some(next);
                continue;
            }
            result = listener.accept() => match result {
                Ok(accepted) => accepted,
                Err(error) => match transient_accept_error(&error) {
                    // M6-C155: descriptor or buffer exhaustion, or a peer that
                    // aborted before accept, is not the listener's failure.
                    // Release the slot, back off so a pending connection
                    // cannot spin the loop, and keep serving.
                    Some(class) => {
                        drop(slot);
                        let backoff = accept_error_backoff(class);
                        if backoff.is_zero() {
                            // Peer-caused: retry at once, as axum does, so a
                            // client that connects and resets cannot throttle
                            // the listener.
                            tracing::debug!(listener = listener_name, class, "accept failed; peer went away");
                            continue;
                        }
                        log_accept_error(&ACCEPT_ERROR_LOG, listener_name, class);
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => break,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        continue;
                    }
                    None => {
                        first_error = Some(TransportError::Accept(error));
                        break;
                    }
                },
            },
        };
        // A permit may have been released while this slot waited in accept.
        let slot = match slot {
            Slot::Refuse(refusal) => match permits.clone().try_acquire_owned() {
                Ok(permit) => {
                    drop(refusal);
                    Slot::Serve(permit)
                }
                Err(_) => Slot::Refuse(refusal),
            },
            // Those that wait already come first.
            Slot::Wait if room.as_ref().is_some_and(|room| !room.is_wanted()) => permits
                .clone()
                .try_acquire_owned()
                .map_or(Slot::Wait, Slot::Serve),
            slot => slot,
        };
        if let Err(error) = configure_accepted_socket(&stream, &socket_options, remote_addr) {
            first_error = Some(error);
            break;
        }
        let acceptor = acceptor.clone();
        let connection_cancel = child_cancel.child_token();
        match slot {
            Slot::Wait => {
                pressure.record_full();
                let turned_away = room.as_mut().and_then(|room| {
                    room.waits((stream, remote_addr), remote_addr.ip(), &pressure)
                });
                if let Some(answer) = turned_away.and_then(|(stream, _)| refuse(stream)) {
                    tasks.spawn(answer);
                }
            }
            Slot::Serve(permit) => {
                let placed = room.as_mut().map(|room| room.placed(remote_addr.ip()));
                pressure.gave_place();
                tasks.spawn(serve(stream, remote_addr, permit, placed));
            }
            Slot::Refuse(refusal) => {
                pressure.record_full();
                // M6-C193 hand-off: on a listener with turnover, wait briefly
                // (before any TLS work) in the permit queue, so a permit freed
                // by turnover reaches a connection that was already waiting.
                let handoff = turnover.map(|policy| (policy, permits.clone()));
                let routes = AuthenticatedRoutes {
                    router: router.clone(),
                    route_mode: route_mode.clone(),
                    tcp_start: tcp_start.clone(),
                };
                let pressure = pressure.clone();
                let diagnostics = socket_options.diagnostics.clone();
                tasks.spawn(async move {
                    if let Some((policy, permits)) = handoff {
                        let permit = tokio::select! {
                            biased;
                            _ = connection_cancel.cancelled() => return Ok(()),
                            permit = timeout(crate::HANDOFF_WAIT, permits.acquire_owned()) => permit,
                        };
                        if let Ok(Ok(permit)) = permit {
                            // The refusal slot is not needed any more.
                            drop(refusal);
                            pressure.record_handoff();
                            let turnover = crate::fairness::ConnectionTurnover::new(
                                policy, pressure, None,
                            );
                            if let Err(error) = serve_with_standing(
                                (stream, remote_addr),
                                permit,
                                acceptor,
                                routes,
                                connection_cancel,
                                timeouts,
                                listener_name,
                                Some(turnover),
                                None,
                                None,
                            )
                            .await
                            {
                                tracing::debug!(peer_ipv6 = remote_addr.is_ipv6(), ?error, "TLS/HTTP connection closed");
                            }
                            return Ok(());
                        }
                    }
                    refuse_over_limit(
                        stream,
                        refusal,
                        acceptor,
                        connection_cancel,
                        capacity,
                        timeouts,
                        listener_name,
                        diagnostics,
                        pressure,
                    )
                    .await
                });
            }
        }
    }

    // Close the listening socket now.  After a stop-accepting request the
    // connections already accepted are served until the listener itself is
    // cancelled; a connection waiting in the listen backlog is reset.
    drop(listener);
    if accepting_stopped {
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                Some(result) = tasks.join_next() => {
                    if let Err(error) = joined_result(result) {
                        first_error = Some(error);
                        break;
                    }
                }
            }
        }
    }
    if first_error.is_some() {
        cancel.cancel();
    }
    child_cancel.cancel();
    while let Some(result) = tasks.join_next().await {
        let result = match result {
            Ok(result) => result,
            Err(error) => Err(TransportError::Task(error)),
        };
        if let Err(error) = result {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// What there is to do for the connections that wait for a place.
enum Turn {
    /// A place is free.
    Free(tokio::sync::OwnedSemaphorePermit),
    /// One has waited for long enough, or a stranger has had its time.
    Due,
}

/// Never resolves while no connection waits.
async fn next_turn<C>(
    room: Option<&crate::room::Room<C>>,
    permits: &Arc<tokio::sync::Semaphore>,
    refusals: &tokio::sync::Semaphore,
) -> Turn {
    let can_answer = refusals.available_permits() > 0;
    let Some(due) = room.and_then(|room| room.next_due(can_answer)) else {
        return std::future::pending().await;
    };
    tokio::select! {
        biased;
        Ok(permit) = permits.clone().acquire_owned() => Turn::Free(permit),
        () = tokio::time::sleep_until(due) => Turn::Due,
    }
}

/// A connection permit, or a slot to answer one connection over the limit.
enum Slot {
    Serve(tokio::sync::OwnedSemaphorePermit),
    Refuse(tokio::sync::OwnedSemaphorePermit),
    /// On a listener that makes room: the connection waits for a place.
    Wait,
}

/// Wait for a connection permit, or failing that a refusal slot, preferring a
/// permit.  `None` only if a semaphore was closed, which this module never
/// does.
async fn next_slot<C>(
    permits: &Arc<tokio::sync::Semaphore>,
    refusals: &Arc<tokio::sync::Semaphore>,
    room: Option<&crate::room::Room<C>>,
) -> Option<Slot> {
    if let Some(room) = room {
        room.may_accept().await;
        return Some(Slot::Wait);
    }
    if let Ok(permit) = permits.clone().try_acquire_owned() {
        return Some(Slot::Serve(permit));
    }
    if let Ok(refusal) = refusals.clone().try_acquire_owned() {
        return Some(Slot::Refuse(refusal));
    }
    tokio::select! {
        biased;
        permit = permits.clone().acquire_owned() => permit.ok().map(Slot::Serve),
        refusal = refusals.clone().acquire_owned() => refusal.ok().map(Slot::Refuse),
    }
}

fn joined_result(
    result: Result<Result<(), TransportError>, tokio::task::JoinError>,
) -> Result<(), TransportError> {
    match result {
        Ok(result) => result,
        Err(error) => Err(TransportError::Task(error)),
    }
}

/// The process-wide limit on over-capacity refusal lines, keyed by listener.
static CAPACITY_REFUSAL_LOG: std::sync::LazyLock<crate::log_limit::RefusalLogLimiter> =
    std::sync::LazyLock::new(crate::log_limit::RefusalLogLimiter::with_defaults);

/// The `503 CONNECTION_LIMIT` answer.  It is built from constants only: no
/// request data reaches it.
fn connection_limit_response(version: http::Version) -> axum::response::Response {
    let retry_after_seconds = CONNECTION_LIMIT_RETRY_AFTER_MS.div_ceil(1_000);
    let mut response = axum::response::Response::new(axum::body::Body::from(CONNECTION_LIMIT_BODY));
    *response.status_mut() = http::StatusCode::SERVICE_UNAVAILABLE;
    let headers = response.headers_mut();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    headers.insert(
        http::header::RETRY_AFTER,
        http::HeaderValue::from(retry_after_seconds),
    );
    // HTTP/2 forbids connection-specific headers; it closes with GOAWAY.
    if version < http::Version::HTTP_2 {
        headers.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("close"),
        );
    }
    response
}

/// Answer every request on an over-capacity connection with
/// [`connection_limit_response`], after reading at most
/// [`MAX_REFUSAL_BODY_BYTES`] of its body.
fn connection_limit_router() -> Router {
    Router::new().fallback(|request: axum::extract::Request| async move {
        let version = request.version();
        // The outcome is ignored: an oversized or broken body still gets the
        // refusal.  Only a body read to its end avoids a reset on close.
        let _ = axum::body::to_bytes(request.into_body(), MAX_REFUSAL_BODY_BYTES).await;
        connection_limit_response(version)
    })
}

/// Count and answer one connection over the limit. `_slot` is its refusal slot.
#[allow(clippy::too_many_arguments)]
async fn refuse_over_limit(
    stream: TcpStream,
    _slot: tokio::sync::OwnedSemaphorePermit,
    acceptor: TlsAcceptor,
    cancel: CancellationToken,
    capacity: ListenerCapacity,
    timeouts: ListenerTimeouts,
    listener: &'static str,
    diagnostics: Option<AcceptedSocketDiagnostics>,
    pressure: Arc<crate::fairness::ListenerPressure>,
) -> Result<(), TransportError> {
    if let Some(diagnostics) = &diagnostics {
        diagnostics.record_capacity_refusal();
    }
    pressure.record_refusal();
    if let Some(suppressed) = CAPACITY_REFUSAL_LOG.admit(listener) {
        tracing::info!(
            phase = "listener_capacity",
            listener,
            max_connections = capacity.max_connections,
            suppressed,
            "refusing connection over the listener connection limit"
        );
    }
    refuse_connection(
        stream,
        acceptor,
        cancel,
        capacity.refusal_timeout,
        timeouts,
        listener,
        &TLS_REFUSAL_LOG,
    )
    .await;
    Ok(())
}

/// Serve one over-capacity connection: TLS, one `503 CONNECTION_LIMIT`
/// answer, then a graceful close (`Connection: close` on HTTP/1, GOAWAY on
/// HTTP/2).  The whole life is bounded by `refusal_timeout`; a peer that has
/// not finished by then is dropped, which releases the refusal slot.
async fn refuse_connection(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    cancel: CancellationToken,
    refusal_timeout: Duration,
    timeouts: ListenerTimeouts,
    listener: &'static str,
    tls_refusal_log: &crate::log_limit::RefusalLogLimiter,
) {
    let refusal = async {
        let tls_stream = match acceptor.accept(stream).await {
            Ok(tls_stream) => tls_stream,
            Err(error) => {
                // M6-C156: the same level, label and rate limit as a TLS
                // refusal on a served connection.
                log_handshake_failure(tls_refusal_log, listener, &error);
                return;
            }
        };
        let first_request = CancellationToken::new();
        let service = ObserveFirstRequest {
            inner: TowerToHyperService::new(connection_limit_router().into_service()),
            first_request: first_request.clone(),
        };
        let mut builder = auto::Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .keep_alive(false)
            .max_headers(DEFAULT_MAX_HTTP1_HEADERS)
            .header_read_timeout(Some(timeouts.http1_header_read_timeout));
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(1)
            .max_header_list_size(DEFAULT_MAX_HTTP2_HEADER_LIST_BYTES);
        let connection = builder.serve_connection(TokioIo::new(tls_stream), service);
        tokio::pin!(connection);
        let mut phase = RefusalPhase::Answering;
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled(), if phase == RefusalPhase::Answering => {
                    if let Ok(next) = phase.on_event(RefusalEvent::ListenerCancelled) {
                        phase = next;
                        connection.as_mut().graceful_shutdown();
                    }
                }
                _ = &mut connection => return,
                _ = first_request.cancelled(), if phase == RefusalPhase::Answering => {
                    // One answer per connection: stop accepting further
                    // requests and close once the refusal is written.
                    if let Ok(next) = phase.on_event(RefusalEvent::FirstRequest) {
                        phase = next;
                        connection.as_mut().graceful_shutdown();
                    }
                }
            }
        }
    };
    if timeout(refusal_timeout, refusal).await.is_err() {
        tracing::debug!("over-capacity connection did not finish within the refusal bound");
    }
}

fn validate_origin_pins(pins: &[SpkiSha256]) -> Result<(), TransportError> {
    if !(1..=2).contains(&pins.len()) {
        return Err(TransportError::InvalidOriginPins { count: pins.len() });
    }
    Ok(())
}

fn verify_origin_peer_pin<S>(
    stream: &TlsStream<S>,
    pins: &[SpkiSha256],
) -> Result<VerifiedOrigin, &'static str> {
    let Some(certificates) = stream.get_ref().1.peer_certificates() else {
        return Err("peer_certificate_missing");
    };
    let Some(leaf) = certificates.first() else {
        return Err("peer_certificate_missing");
    };
    let (peer_spki_sha256, not_before, expires_at) =
        crate::tls::leaf_pin_and_validity(leaf.as_ref()).map_err(|_| "peer_certificate_invalid")?;
    if pins.contains(&peer_spki_sha256) {
        Ok(VerifiedOrigin {
            peer_spki_sha256,
            not_before,
            expires_at,
        })
    } else {
        Err("peer_spki_pin_mismatch")
    }
}

/// Disable Nagle's algorithm on an accepted socket (task row M6-C124).
///
/// Both listeners carry request/reply traffic in small TLS records: a
/// WebSocket frame to a device and the device's reply, or an HTTP response
/// head and body to a consumer.  With Nagle on, a small write that follows an
/// unacknowledged one waits for the peer's delayed ACK (40 ms on Linux).
/// Bulk transfers are unaffected in kind: they fill whole segments, which
/// Nagle never held back.  Listener-option inheritance differs across
/// platforms, so the option is set on each accepted socket.  A failure is
/// connection-local (a peer that already reset makes some platforms refuse
/// the option) and the connection is still served; the diagnostics count it.
fn set_accepted_nodelay(
    stream: &TcpStream,
    diagnostics: Option<&AcceptedSocketDiagnostics>,
    remote_addr: std::net::SocketAddr,
) {
    if let Err(error) = stream.set_nodelay(true) {
        tracing::debug!(peer_ipv6 = remote_addr.is_ipv6(), %error, "TCP_NODELAY could not be set on an accepted socket");
    }
    if let Some(diagnostics) = diagnostics {
        diagnostics.record_nodelay(stream.nodelay().unwrap_or(false));
    }
}

// A multiplexed local HTTP caller can grow a multi-MiB write queue.
// On macOS it competes with the exit's connections to local origins
// for network buffers. Limit data queued for the caller
// without changing HTTP/2 flow control or the tunnel budget (M6-C515).
#[cfg(target_os = "macos")]
const LOOPBACK_CALLER_SEND_BYTES: usize = 256 * 1024;

fn configure_accepted_socket(
    stream: &TcpStream,
    options: &AcceptedSocketOptions,
    remote_addr: std::net::SocketAddr,
) -> Result<(), TransportError> {
    set_accepted_nodelay(stream, options.diagnostics.as_ref(), remote_addr);
    #[cfg(target_os = "macos")]
    if options.send_buffer_bytes.is_none()
        && loopback::is_consumer(options.listener.unwrap_or("unnamed"), remote_addr)
        && let Err(error) = SockRef::from(stream).set_send_buffer_size(LOOPBACK_CALLER_SEND_BYTES)
    {
        // This is a hint. A refused option must never stop the listener.
        tracing::debug!(%error, "loopback caller send buffer hint was declined");
    }
    let socket = SockRef::from(stream);
    if options.listener == Some("consumer") {
        // A caller's CONNECT can be silent for a day, and nothing else tells of
        // one whose machine went to sleep: it would keep its place all along.
        let asks = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(30))
            .with_interval(Duration::from_secs(10));
        if let Err(error) = socket.set_tcp_keepalive(&asks) {
            tracing::debug!(peer_ipv6 = remote_addr.is_ipv6(), %error, "keepalive could not be set for a caller");
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(name) = options.congestion
        && let Err(error) = SockRef::from(stream).set_tcp_congestion(name.as_bytes())
    {
        tracing::debug!(peer_ipv6 = remote_addr.is_ipv6(), %error, "the host refused this congestion controller");
    }
    if options.send_buffer_bytes.is_none() && options.diagnostics.is_none() {
        return Ok(());
    }

    if let Some(requested_bytes) = options.send_buffer_bytes {
        socket
            .set_send_buffer_size(requested_bytes as usize)
            .map_err(|source| TransportError::SocketConfiguration {
                requested_bytes,
                source,
            })?;
    }
    let actual_bytes =
        socket
            .send_buffer_size()
            .map_err(|source| TransportError::SocketConfiguration {
                requested_bytes: options.send_buffer_bytes.unwrap_or_default(),
                source,
            })?;
    if let Some(diagnostics) = &options.diagnostics {
        diagnostics.record_send_buffer_bytes(actual_bytes);
    }
    // An ephemeral source address can identify a private endpoint or reuse
    // its port later in a capture. Record the family without the IP or port.
    tracing::debug!(
        peer_ipv6 = remote_addr.is_ipv6(),
        requested_send_buffer_bytes = options.send_buffer_bytes,
        accepted_send_buffer_bytes = actual_bytes,
        "configured accepted TCP socket"
    );
    Ok(())
}

/// Hyper service wrapper that records the first dispatched request.
///
/// Hyper calls the service only after it has parsed a complete request head, so
/// the first call is the exact boundary between the bounded pre-request phase
/// and an established connection.  The wrapper adds no per-request state and
/// retains no request data.
#[derive(Clone)]
struct ObserveFirstRequest<S> {
    inner: S,
    first_request: CancellationToken,
}

impl<S, R> hyper::service::Service<R> for ObserveFirstRequest<S>
where
    S: hyper::service::Service<R>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn call(&self, request: R) -> Self::Future {
        self.first_request.cancel();
        self.inner.call(request)
    }
}

/// Hyper service wrapper that applies connection turnover (task row
/// M6-C193) to each response.
///
/// It counts each dispatched request and, when the listener is under pressure
/// and this connection has used its budget, closes the connection after the
/// response it is returning: `Connection: close` on HTTP/1, a GOAWAY on
/// HTTP/2 (via [`crate::fairness::ConnectionTurnover::goaway`]).  A
/// `101 Switching Protocols` response is never marked, so an upgraded
/// connection (a device or consumer WebSocket) is never recycled, and a
/// response body is never cut: HTTP/1 closes after the body ends, and HTTP/2
/// GOAWAY lets accepted streams finish.
#[derive(Clone)]
struct TurnoverService<S> {
    inner: S,
    turnover: Option<Arc<crate::fairness::ConnectionTurnover>>,
}

impl<S, B, ResBody> hyper::service::Service<http::Request<B>> for TurnoverService<S>
where
    S: hyper::service::Service<http::Request<B>, Response = http::Response<ResBody>>,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    ResBody: hyper::body::Body + Unpin + Send + 'static,
{
    type Response = http::Response<crate::fairness::WatchedBody<ResBody>>;
    type Error = S::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn call(&self, request: http::Request<B>) -> Self::Future {
        use crate::fairness::WatchedBody;
        let Some(turnover) = self.turnover.clone() else {
            let response = self.inner.call(request);
            return Box::pin(async move {
                Ok(response.await?.map(|body| WatchedBody::new(body, None)))
            });
        };
        turnover.on_request();
        let work = turnover.work();
        let version = request.version();
        let response = self.inner.call(request);
        Box::pin(async move {
            let mut response = response.await?;
            if response.status() != http::StatusCode::SWITCHING_PROTOCOLS && turnover.recycle_now()
            {
                if version < http::Version::HTTP_2 {
                    response.headers_mut().insert(
                        http::header::CONNECTION,
                        http::HeaderValue::from_static("close"),
                    );
                } else {
                    turnover.goaway.cancel();
                }
            }
            drop(work);
            Ok(response.map(|body| WatchedBody::new(body, Some(turnover))))
        })
    }
}

struct AuthenticatedRoutes {
    router: Router,
    route_mode: ListenerRouteMode,
    tcp_start: TcpStart,
}

async fn accept_tls<IO>(
    stream: IO,
    acceptor: TlsAcceptor,
    cancel: &CancellationToken,
    timeouts: ListenerTimeouts,
    listener: &'static str,
) -> Option<TlsStream<IO>>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let handshake = timeout(
        timeouts.handshake_timeout,
        HANDSHAKES.run(acceptor.accept(stream)),
    );
    match tokio::select! {
        _ = cancel.cancelled() => return None,
        result = handshake => result,
    } {
        Ok(Ok(stream)) => Some(stream),
        Ok(Err(error)) => {
            // Certificate failures, protocol mismatches, and missing client
            // certificates are expected per-connection authentication failures.
            // Task row M6-C52: a certificate refusal is the answer to "why is
            // my device refused", so it is logged at the default level with a
            // fixed label. DEP-25 can also label negotiation failures.
            // A health check's bare TCP close stays at debug.
            // Any peer that can reach the listener can trigger it, so the
            // line is rate limited per label (review of M6-C52).
            log_handshake_failure(&TLS_REFUSAL_LOG, listener, &error);
            None
        }
        Err(_) => {
            tracing::debug!("TLS handshake timed out");
            None
        }
    }
}

/// Connections that wait to be accepted: after a restart every device returns
/// at once. Tokio's own number is 1,024, and Linux takes no more than
/// `net.core.somaxconn`.
const LISTEN_BACKLOG: u32 = 4_096;

/// How long a connection may wait for its handshake to start. A device gives
/// up after ten seconds, and the handshake has to fit in too.
///
/// The public listener's is the same. In a crowd all times up to the longest
/// patience are taken, and whoever has less would find none.
const HANDSHAKE_PATIENCE: std::time::Duration = tunnel_rush::PATIENCE;

/// Open a public listener.
///
/// # Errors
/// The address cannot be used.
pub fn listen(address: std::net::SocketAddr) -> std::io::Result<TcpListener> {
    let socket = if address.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(LISTEN_BACKLOG)
}

/// [`serve_connection`] until the connection has to give its place up.
#[allow(clippy::too_many_arguments)]
async fn serve_with_standing(
    socket: (TcpStream, std::net::SocketAddr),
    permit: tokio::sync::OwnedSemaphorePermit,
    acceptor: TlsAcceptor,
    routes: AuthenticatedRoutes,
    cancel: CancellationToken,
    timeouts: ListenerTimeouts,
    listener: &'static str,
    turnover: Option<Arc<crate::fairness::ConnectionTurnover>>,
    second: Option<Expected>,
    placed: Option<crate::room::Placed>,
) -> Result<(), TransportError> {
    let mut routes = routes;
    let standing = placed.as_ref().map(|placed| placed.0.clone());
    if let Some(standing) = &standing {
        routes.router = routes.router.layer(Extension(standing.clone()));
    }
    let served = serve_connection(
        socket, permit, acceptor, routes, cancel, timeouts, listener, turnover, second, standing,
    );
    let Some(placed) = placed else {
        return served.await;
    };
    tokio::select! {
        biased;
        () = placed.0.told_to_leave() => Ok(()),
        result = served => result,
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_connection(
    socket: (TcpStream, std::net::SocketAddr),
    // Held until the connection ends, unless a device callback takes it.
    permit: tokio::sync::OwnedSemaphorePermit,
    acceptor: TlsAcceptor,
    routes: AuthenticatedRoutes,
    cancel: CancellationToken,
    timeouts: ListenerTimeouts,
    listener: &'static str,
    turnover: Option<Arc<crate::fairness::ConnectionTurnover>>,
    // Where to say that a device's second connection is due.
    second: Option<Expected>,
    standing: Option<crate::ConnectionStanding>,
) -> Result<(), TransportError> {
    // `false` once the listener has given the place away.
    let shown = || {
        standing
            .as_ref()
            .is_none_or(crate::ConnectionStanding::has_shown_who_it_is)
    };
    let AuthenticatedRoutes {
        router,
        route_mode,
        tcp_start,
    } = routes;
    // Keep the authenticated H2 callback's concrete StartStream and the
    // pinned origin path intact. Use the peer from accept, never a header.
    #[cfg(target_os = "macos")]
    if let ListenerRouteMode::Direct(None, credit) = &route_mode
        && loopback::is_consumer(listener, socket.1)
    {
        let stream = loopback::Loopback::new(socket.0);
        let Some(tls) = accept_tls(stream, acceptor, &cancel, timeouts, listener).await else {
            return Ok(());
        };
        let identity = verified_identity(&tls)?;
        if identity.is_some() && !shown() {
            return Ok(());
        }
        let credit = credit.connection(tls.get_ref().1.alpn_protocol());
        return serve_authenticated_io(
            tls,
            router,
            HttpPeer::Direct(identity, credit),
            cancel,
            timeouts,
            turnover,
            ServeIoOptions::default(),
        )
        .await;
    }
    let stream = tcp_start.wrap(socket.0);
    let accepted = Box::pin(accept_tls(stream, acceptor, &cancel, timeouts, listener));
    let Some(tls_stream) = accepted.await else {
        return Ok(());
    };

    match route_mode {
        ListenerRouteMode::ConsumerProxy(pins, credit) => {
            let session = tls_stream.get_ref().1;
            let Some(leaf) = session.peer_certificates().and_then(|chain| chain.first()) else {
                return Ok(());
            };
            let Ok((pin, not_before, expires_at)) =
                crate::tls::leaf_pin_and_validity(leaf.as_ref())
            else {
                return Ok(());
            };
            if !pins.contains(&pin) || !shown() {
                return Ok(());
            }
            let proxy = VerifiedConsumerProxy {
                pin,
                not_before,
                expires_at,
            };
            let credit = credit.connection(session.alpn_protocol());
            serve_authenticated_io(
                tls_stream,
                router.layer(Extension(proxy)),
                HttpPeer::Direct(None, credit),
                cancel,
                timeouts,
                turnover,
                ServeIoOptions::default(),
            )
            .await
        }
        ListenerRouteMode::PinnedOrigin(pins) => {
            let origin = match verify_origin_peer_pin(&tls_stream, &pins) {
                Ok(origin) => origin,
                Err(reason) => {
                    tracing::debug!(reason, "origin TLS peer rejected before HTTP serving");
                    return Ok(());
                }
            };
            if !shown() {
                return Ok(());
            }
            // Record only the first authenticated origin connection in this
            // process. Viewer TLS terminates separately at the edge.
            static ORIGIN_TLS_RECORDED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
            ORIGIN_TLS_RECORDED.get_or_init(|| {
                let session = tls_stream.get_ref().1;
                tracing::info!(
                    protocol = ?session.protocol_version(),
                    group = ?session.negotiated_key_exchange_group().map(|kx| kx.name()),
                    "authenticated origin TLS"
                );
            });
            serve_authenticated_io(
                tls_stream,
                router,
                HttpPeer::PinnedOrigin(origin),
                cancel,
                timeouts,
                turnover,
                ServeIoOptions::default(),
            )
            .await
        }
        ListenerRouteMode::Direct(h2, credit) => {
            let identity = verified_identity(&tls_stream)?;
            if identity.is_some() && !shown() {
                return Ok(());
            }
            if let Some(second) = second
                && identity
                    .as_ref()
                    .is_some_and(|identity| identity.role().is_device())
            {
                second.expect(socket.1.ip());
            }
            if tls_stream
                .get_ref()
                .1
                .alpn_protocol()
                .is_some_and(|protocol| protocol == &b"h2"[..])
                && let Some(handler) = h2
            {
                let Some(identity) = identity.filter(|identity| identity.role().is_device()) else {
                    tracing::debug!(
                        "closing opted-in HTTP/2 device connection without a verified device identity"
                    );
                    return Ok(());
                };
                // The callback bypasses Axum. Release the private route table
                // created for ConnectionStanding. serve_with_standing owns Placed.
                #[cfg(feature = "h2-release-router")]
                if standing.is_some() {
                    drop(router);
                }
                let callback = async move {
                    match (handler, tls_stream) {
                        (H2Handler::Buffered(serve), TlsStream::Usual(stream)) => {
                            serve(stream, identity, permit).await;
                        }
                        (H2Handler::Device(serve), stream) => {
                            serve(stream, identity, permit).await;
                        }
                        (H2Handler::Buffered(_), TlsStream::Quiet(_)) => {
                            return Err(TransportError::Http(
                                "buffered HTTP/2 callback requires tokio-rustls".into(),
                            ));
                        }
                    }
                    Ok(())
                };
                return tokio::select! {
                    biased;
                    _ = cancel.cancelled() => Ok(()),
                    result = callback => result,
                };
            }
            let credit = credit.connection(tls_stream.get_ref().1.alpn_protocol());
            serve_authenticated_io(
                tls_stream,
                router,
                HttpPeer::Direct(identity, credit),
                cancel,
                timeouts,
                turnover,
                ServeIoOptions::default(),
            )
            .await
        }
    }
}

/// Serve an Axum router over one already-established byte stream.
///
/// This is the HTTP half of [`serve`]'s per-connection work with the TLS
/// accept removed: the same HTTP/1.1 and HTTP/2 limits, the same pre-request
/// and header-read deadlines, upgrades enabled, and a graceful drain on
/// cancellation.  It exists for a host process that terminates TLS and owns
/// the listener itself (an embedding web server) and hands each connection's
/// bytes to the relay.
///
/// `identity` is placed in request extensions exactly as [`serve`] does for
/// an mTLS connection.  A [`TlsIdentity`] cannot be constructed outside this
/// crate without a verification step, so `Some` always carries an identity a
/// verifier produced; pass `None` for a stream that carries no transport
/// identity, and authenticate in the protocol instead.
///
/// The caller bounds how many streams it serves at once: no listener permit
/// is involved here.
pub async fn serve_io<IO>(
    io: IO,
    router: Router,
    identity: Option<TlsIdentity>,
    cancel: CancellationToken,
    timeouts: ListenerTimeouts,
) -> Result<(), TransportError>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    serve_io_with_options(
        io,
        router,
        identity,
        cancel,
        timeouts,
        ServeIoOptions::default(),
    )
    .await
}

/// How [`serve_io_with_options`] serves one byte stream.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServeIoOptions {
    /// Answer at most one request on a stream that is not upgraded, then
    /// close it.
    ///
    /// A host that hands over a stream because of one request it inspected
    /// (an `Upgrade:` request, for example) has vetted that request only.
    /// With HTTP/1.1 keep-alive a refused upgrade would be followed by any
    /// further request on the same bytes, none of which passed the host's own
    /// routing, authentication or limits.  When set, HTTP/1.1 keep-alive is
    /// off (the one answer carries `Connection: close`) and HTTP/2, which
    /// multiplexes requests, is not spoken.  A successful upgrade is
    /// unaffected.  The default, `false`, is the relay's own listeners'
    /// behaviour.
    pub single_request: bool,
}

/// [`serve_io`] with explicit [`ServeIoOptions`].
pub async fn serve_io_with_options<IO>(
    io: IO,
    router: Router,
    identity: Option<TlsIdentity>,
    cancel: CancellationToken,
    timeouts: ListenerTimeouts,
    options: ServeIoOptions,
) -> Result<(), TransportError>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    timeouts.validate()?;
    serve_authenticated_io(
        io,
        router,
        HttpPeer::Direct(identity, Http2RequestWindow::Full.into()),
        cancel,
        timeouts,
        None,
        options,
    )
    .await
}

// A pinned intermediary authenticates the origin hop only. Its identity
// must never be installed as a device identity on a pooled connection.
enum HttpPeer {
    Direct(Option<TlsIdentity>, ConnectionCredit),
    PinnedOrigin(VerifiedOrigin),
}

async fn serve_authenticated_io<IO>(
    io: IO,
    router: Router,
    peer: HttpPeer,
    cancel: CancellationToken,
    timeouts: ListenerTimeouts,
    turnover: Option<Arc<crate::fairness::ConnectionTurnover>>,
    options: ServeIoOptions,
) -> Result<(), TransportError>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(io);
    let (router, http1_only, credit) = match peer {
        HttpPeer::Direct(Some(identity), credit) => {
            (router.layer(Extension(identity)), false, credit)
        }
        HttpPeer::Direct(None, credit) => (router, false, credit),
        HttpPeer::PinnedOrigin(origin) => (
            router.layer(Extension(origin)),
            true,
            Http2RequestWindow::Full.into(),
        ),
    };
    let router = if options.single_request {
        router.layer(axum::middleware::map_response(close_unless_upgraded))
    } else {
        router
    };
    let first_request = CancellationToken::new();
    // M6-C193: an HTTP/2 connection chosen for turnover sends GOAWAY; one
    // that has none never does.
    let goaway = turnover
        .as_ref()
        .map_or_else(CancellationToken::new, |turnover| turnover.goaway.clone());
    let watched = turnover.clone();
    let service = TurnoverService {
        inner: ObserveFirstRequest {
            inner: TowerToHyperService::new(router.into_service()),
            first_request: first_request.clone(),
        },
        turnover,
    };
    let mut builder = auto::Builder::new(TokioExecutor::new());
    // Hyper discards its header-read deadline and logs a warning when no timer
    // is installed, so install one before configuring that deadline.
    builder
        .http1()
        .timer(TokioTimer::new())
        .max_headers(DEFAULT_MAX_HTTP1_HEADERS)
        .header_read_timeout(Some(timeouts.http1_header_read_timeout));
    builder
        .http2()
        .timer(TokioTimer::new())
        .initial_stream_window_size(credit.request.bytes())
        .initial_connection_window_size(credit.window())
        .max_concurrent_streams(credit.streams())
        .max_send_buf_size(H2_STREAM_SEND_BUFFER)
        .max_header_list_size(DEFAULT_MAX_HTTP2_HEADER_LIST_BYTES);
    if options.single_request || http1_only {
        // Hyper's HTTP/1 server is used directly when the caller requests a
        // single request or when the origin listener must not speak HTTP/2.
        // In single-request mode, keep-alive is ended by
        // `close_unless_upgraded` on the response, not by the builder's
        // `keep_alive(false)`, which would also put `Connection: close` on a
        // `101` and break the upgrade.
        let mut http1 = hyper::server::conn::http1::Builder::new();
        http1
            .timer(TokioTimer::new())
            .max_headers(DEFAULT_MAX_HTTP1_HEADERS)
            .header_read_timeout(Some(timeouts.http1_header_read_timeout));
        let connection = Box::pin(http1.serve_connection(io, service).with_upgrades());
        return drive_connection(
            connection,
            |connection| connection.graceful_shutdown(),
            cancel,
            goaway,
            watched,
            first_request,
            timeouts,
        )
        .await;
    }
    let connection = Box::pin(builder.serve_connection_with_upgrades(io, service));
    drive_connection(
        connection,
        |connection| connection.graceful_shutdown(),
        cancel,
        goaway,
        watched,
        first_request,
        timeouts,
    )
    .await
}

/// Mark every answer that is not a protocol switch `Connection: close`, so
/// hyper ends the HTTP/1.1 connection after writing it and never reads a
/// further request ([`ServeIoOptions::single_request`]).
async fn close_unless_upgraded(mut response: axum::response::Response) -> axum::response::Response {
    if response.status() != axum::http::StatusCode::SWITCHING_PROTOCOLS {
        response.headers_mut().insert(
            axum::http::header::CONNECTION,
            axum::http::HeaderValue::from_static("close"),
        );
    }
    response
}

/// Drive one served connection to its end under the connection deadlines.
/// `graceful` asks the connection to finish what it has accepted and close.
async fn drive_connection<C, E>(
    mut connection: std::pin::Pin<Box<C>>,
    graceful: impl Fn(std::pin::Pin<&mut C>),
    cancel: CancellationToken,
    goaway: CancellationToken,
    turnover: Option<Arc<crate::fairness::ConnectionTurnover>>,
    first_request: CancellationToken,
    timeouts: ListenerTimeouts,
) -> Result<(), TransportError>
where
    C: Future<Output = Result<(), E>>,
    E: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    // The pre-request deadline is armed from the completed handshake and
    // disarmed for good by the first dispatched request.  Returning on the
    // deadline drops the connection future and its TLS stream, which closes the
    // socket and releases this task's listener permit.
    let pre_request_deadline = tokio::time::sleep(timeouts.pre_request_timeout);
    tokio::pin!(pre_request_deadline);
    let mut phase = ServedConnectionPhase::PreRequest;

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                graceful(connection.as_mut());
                return connection.await.map_err(|error| TransportError::Http(error.into().to_string()));
            }
            result = &mut connection => {
                let Err(error) = result else {
                    return Ok(());
                };
                let error = error.into();
                // Hyper may expire the header timer before our outer
                // pre-request deadline, even on a completely silent stream.
                // Both are ordinary idle closes until the first dispatch.
                if phase == ServedConnectionPhase::PreRequest
                    && !first_request.is_cancelled()
                    && error.downcast_ref::<hyper::Error>().is_some_and(hyper::Error::is_timeout)
                {
                    tracing::debug!("closing idle connection at the first header deadline");
                    return Ok(());
                }
                return Err(TransportError::Http(error.to_string()));
            }
            _ = goaway.cancelled(), if phase.awaits_goaway() => {
                // HTTP/2 turnover (M6-C193): GOAWAY, then every stream
                // already accepted runs to its end before the connection
                // future completes and releases the permit.
                if let Ok(next) = phase.on_event(ServedConnectionEvent::Turnover) {
                    phase = next;
                    graceful(connection.as_mut());
                }
            }
            () = without_work(turnover.as_deref(), !phase.awaits_goaway()) => {
                // To be asked is all that a connection without an open answer
                // needs. One that was asked and is still here without work is
                // not waited for.
                let Ok(next) = phase.on_event(ServedConnectionEvent::Turnover) else {
                    return Ok(());
                };
                phase = next;
                if let Some(turnover) = &turnover {
                    turnover.closes_idle();
                }
                graceful(connection.as_mut());
            }
            _ = first_request.cancelled(), if phase == ServedConnectionPhase::PreRequest => {
                if let Ok(next) = phase.on_event(ServedConnectionEvent::FirstRequest) {
                    phase = next;
                }
            }
            _ = &mut pre_request_deadline, if phase == ServedConnectionPhase::PreRequest => {
                tracing::debug!(
                    pre_request_timeout_ms = timeouts.pre_request_timeout.as_millis(),
                    "closing connection that dispatched no request before the pre-request deadline"
                );
                return Ok(());
            }
        }
    }
}

/// Never resolves on a listener without turnover.
async fn without_work(turnover: Option<&crate::fairness::ConnectionTurnover>, asked: bool) {
    match turnover {
        Some(turnover) if asked => turnover.still_idle().await,
        Some(turnover) => turnover.idle_under_pressure().await,
        None => std::future::pending().await,
    }
}

/// An event its connection phase has no transition for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IllegalPhaseEvent;

/// Where an over-capacity connection is in its one `503` answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RefusalPhase {
    /// TLS is up; the refusal has not been asked to close yet.
    Answering,
    /// A graceful close was requested: the connection future runs to its end.
    Closing,
}

/// What can move a [`RefusalPhase`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RefusalEvent {
    /// The listener is shutting down.
    ListenerCancelled,
    /// The one request this connection is answered for was dispatched.
    FirstRequest,
}

impl RefusalPhase {
    /// The only place a refusal changes phase.  Either event closes it, once:
    /// a connection already closing refuses both, and the loop above stops
    /// listening for them.
    fn on_event(self, event: RefusalEvent) -> Result<Self, IllegalPhaseEvent> {
        match (self, event) {
            (Self::Answering, RefusalEvent::ListenerCancelled | RefusalEvent::FirstRequest) => {
                Ok(Self::Closing)
            }
            (Self::Closing, _) => Err(IllegalPhaseEvent),
        }
    }
}

/// Where a served connection is between its TLS handshake and its end.
///
/// `PreRequest -> Serving -> GoingAway`, and the connection ends from any of
/// them when its future completes, the listener is cancelled, or -- in
/// `PreRequest` only -- the pre-request deadline fires.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ServedConnectionPhase {
    /// No request dispatched yet: the pre-request deadline is armed.
    PreRequest,
    /// At least one request was dispatched: the deadline is disarmed for good.
    Serving,
    /// Turnover asked for a graceful close (HTTP/2 GOAWAY); accepted streams
    /// run to their end, as long as there is work on them.
    GoingAway,
}

/// What can move a [`ServedConnectionPhase`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ServedConnectionEvent {
    /// Hyper dispatched the connection's first request.
    FirstRequest,
    /// A response chose this connection for turnover.
    Turnover,
}

impl ServedConnectionPhase {
    /// Whether the turnover signal is still to be acted on.
    fn awaits_goaway(self) -> bool {
        self != Self::GoingAway
    }

    /// The only place a served connection changes phase.
    ///
    /// Turnover is raised by a response, so a request was dispatched before
    /// it: `PreRequest + Turnover` therefore also disarms the pre-request
    /// deadline and goes straight to `GoingAway`.  (Before the phases were an
    /// enum this was a `going_away && pre_request_phase` pair that the next
    /// loop turn resolved the same way: the first-request signal, already
    /// raised, is polled before the deadline.)  An event a phase has no
    /// transition for is refused; the loop does not listen for it.
    fn on_event(self, event: ServedConnectionEvent) -> Result<Self, IllegalPhaseEvent> {
        match (self, event) {
            (Self::PreRequest, ServedConnectionEvent::FirstRequest) => Ok(Self::Serving),
            (Self::PreRequest | Self::Serving, ServedConnectionEvent::Turnover) => {
                Ok(Self::GoingAway)
            }
            (Self::Serving, ServedConnectionEvent::FirstRequest) | (Self::GoingAway, _) => {
                Err(IllegalPhaseEvent)
            }
        }
    }
}

#[cfg(feature = "tls-refusal-diagnostics")]
pub(crate) mod refusals;
#[cfg(feature = "tls-refusal-diagnostics")]
use refusals::log_handshake_failure;

/// Log a failed TLS handshake: a certificate refusal at `info` with its fixed
/// label, rate limited per label; anything else at `debug`.  Served and
/// over-capacity connections share it (M6-C156).  Returns the refusal label,
/// if the failure had one.
#[cfg(not(feature = "tls-refusal-diagnostics"))]
fn log_handshake_failure(
    limiter: &crate::log_limit::RefusalLogLimiter,
    listener: &'static str,
    error: &std::io::Error,
) -> Option<&'static str> {
    match tls_refusal_label(error) {
        Some(refusal) => {
            log_tls_refusal(limiter, listener, refusal);
            Some(refusal)
        }
        None => {
            tracing::debug!(?error, "TLS handshake rejected");
            None
        }
    }
}

/// The process-wide limit on `accept failed` lines, keyed by error class.
static ACCEPT_ERROR_LOG: std::sync::LazyLock<crate::log_limit::RefusalLogLimiter> =
    std::sync::LazyLock::new(crate::log_limit::RefusalLogLimiter::with_defaults);

/// Write one `accept failed` line for `class` unless `limiter` suppresses it.
fn log_accept_error(
    limiter: &crate::log_limit::RefusalLogLimiter,
    listener: &'static str,
    class: &'static str,
) -> bool {
    match limiter.admit(class) {
        Some(suppressed) => {
            tracing::warn!(
                phase = "accept_error",
                listener,
                class,
                suppressed,
                backoff_ms = ACCEPT_ERROR_BACKOFF.as_millis() as u64,
                "accept failed; backing off and continuing to serve"
            );
            true
        }
        None => false,
    }
}

/// The process-wide limit on `TLS handshake refused` lines.
static TLS_REFUSAL_LOG: std::sync::LazyLock<crate::log_limit::RefusalLogLimiter> =
    std::sync::LazyLock::new(crate::log_limit::RefusalLogLimiter::with_defaults);

/// Write one `TLS handshake refused` line for `refusal` on `listener` unless
/// `limiter` suppresses it; returns whether it was written.  An admitted line
/// carries `suppressed`, the number of lines for this label the limiter
/// dropped since the previous one.
pub fn log_tls_refusal(
    limiter: &crate::log_limit::RefusalLogLimiter,
    listener: &'static str,
    refusal: &'static str,
) -> bool {
    match limiter.admit(refusal) {
        Some(suppressed) => {
            tracing::info!(
                phase = "tls_refused",
                listener,
                refusal,
                suppressed,
                "TLS handshake refused"
            );
            true
        }
        None => false,
    }
}

/// A fixed, payload-free label for a TLS handshake that failed over a
/// certificate, on either side (task row M6-C52), or `None` for any other
/// handshake failure.  The labels name the rustls error class only: no
/// certificate content, subject, address or alert detail beyond its fixed
/// name reaches the log.
pub(crate) fn tls_refusal_label(error: &std::io::Error) -> Option<&'static str> {
    use rustls::{AlertDescription, CertificateError, Error};
    let error = error.get_ref()?.downcast_ref::<Error>()?;
    Some(match error {
        Error::NoCertificatesPresented => "client_certificate_missing",
        Error::InvalidCertificate(certificate) => match certificate {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                "client_certificate_expired"
            }
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                "client_certificate_not_yet_valid"
            }
            CertificateError::UnknownIssuer => "client_certificate_unknown_issuer",
            CertificateError::BadSignature => "client_certificate_bad_signature",
            CertificateError::Revoked => "client_certificate_revoked",
            CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. } => {
                "client_certificate_wrong_purpose"
            }
            _ => "client_certificate_invalid",
        },
        // The peer refused this listener's own certificate.
        Error::AlertReceived(alert) => match alert {
            AlertDescription::UnknownCA => "peer_refused_server_certificate_unknown_ca",
            AlertDescription::CertificateExpired => "peer_refused_server_certificate_expired",
            AlertDescription::BadCertificate
            | AlertDescription::UnsupportedCertificate
            | AlertDescription::CertificateUnknown
            | AlertDescription::CertificateRevoked
            | AlertDescription::BadCertificateStatusResponse => "peer_refused_server_certificate",
            _ => return None,
        },
        _ => return None,
    })
}

fn verified_identity<S>(stream: &TlsStream<S>) -> Result<Option<TlsIdentity>, TransportError> {
    let certificates = stream.get_ref().1.peer_certificates();
    certificates
        .map(parse_leaf_identity)
        .transpose()
        .map_err(|error: TlsIdentityError| TransportError::Http(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SEND_BUFFER_BYTES: u32 = 16 * 1024;

    #[test]
    fn origin_pin_cannot_extend_the_final_hop_certificate() {
        let origin = VerifiedOrigin {
            peer_spki_sha256: SpkiSha256::from_bytes([1; 32]),
            not_before: 20,
            expires_at: 45,
        };
        for (second, current) in [(19, false), (20, true), (44, true), (45, false)] {
            assert_eq!(
                origin
                    .is_current_at(std::time::UNIX_EPOCH + std::time::Duration::from_secs(second)),
                current
            );
        }
    }

    #[tokio::test]
    async fn http2_windows_advertise_bounded_connection_credit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const MIB: u32 = 1024 * 1024;
        let distant = Http2RequestWindow::Distant { max_streams: 1_024 };
        let pool = Http2Credit::from(distant);
        let slot = pool.connection(Some(b"h2"));
        for (credit, expected) in [
            (Http2RequestWindow::default().into(), (MIB, MIB, 100)),
            (Http2RequestWindow::Shared.into(), (MIB / 8, MIB, 100)),
            (slot, (MIB, 16 * MIB, 1_024)),
            // The pool was empty when this connection arrived.
            (distant.into(), (MIB, MIB, 100)),
        ] {
            let (mut client, server) = tokio::io::duplex(4096);
            let task = tokio::spawn(serve_authenticated_io(
                server,
                Router::new(),
                HttpPeer::Direct(None, credit),
                CancellationToken::new(),
                ListenerTimeouts::default(),
                None,
                ServeIoOptions::default(),
            ));
            // Read the server's actual HTTP/2 settings and connection
            // WINDOW_UPDATE after the client preface and empty SETTINGS.
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
                .await
                .unwrap();
            let (mut stream, mut connection, mut streams) = (None, None, None);
            timeout(Duration::from_secs(5), async {
                for _ in 0..3 {
                    let mut header = [0; 9];
                    client.read_exact(&mut header).await.unwrap();
                    let size = u32::from_be_bytes([0, header[0], header[1], header[2]]);
                    assert!(size <= 1024);
                    assert_eq!(&header[5..], &[0; 4]);
                    let mut body = vec![0; size as usize];
                    client.read_exact(&mut body).await.unwrap();
                    match header[3] {
                        4 => {
                            let (settings, trailing) = body.as_chunks::<6>();
                            assert!(trailing.is_empty());
                            for setting in settings {
                                if setting[..2] == [0, 3] {
                                    streams =
                                        Some(u32::from_be_bytes(setting[2..].try_into().unwrap()));
                                }
                                if setting[..2] == [0, 4] {
                                    stream =
                                        Some(u32::from_be_bytes(setting[2..].try_into().unwrap()));
                                }
                            }
                        }
                        8 => {
                            let increment = u32::from_be_bytes(body.try_into().unwrap());
                            connection = Some(65_535 + increment);
                        }
                        other => panic!("unexpected HTTP/2 frame type {other}"),
                    }
                    if connection.is_some() && stream.is_some() {
                        return;
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(
                (stream, connection, streams),
                (Some(expected.0), Some(expected.1), Some(expected.2))
            );
            drop(client);
            let _ = task.await.unwrap();
        }
        // Serving returned the slot with the connection.
        assert_eq!(pool.distant.available_permits(), H2_DISTANT_CONNECTIONS);
    }

    #[test]
    fn distant_credit_is_bounded_and_only_for_negotiated_http2() {
        let pool = Http2Credit::from(Http2RequestWindow::Distant { max_streams: 1_024 });
        for alpn in [None, Some(&b"http/1.1"[..])] {
            assert_eq!(pool.connection(alpn).window(), H2_CONNECTION_WINDOW);
        }
        let mut held = (0..H2_DISTANT_CONNECTIONS)
            .map(|_| pool.clone().connection(Some(b"h2")))
            .collect::<Vec<_>>();
        assert!(
            held.iter()
                .all(|credit| credit.window() == 16 << 20 && credit.streams() == 1_024)
        );
        assert_eq!(held.len(), 16);
        let late = pool.connection(Some(b"h2"));
        assert_eq!((late.window(), late.streams()), (1 << 20, 100));
        held.pop();
        assert_eq!(pool.connection(Some(b"h2")).window(), 16 << 20);
        // The credit and the stream count are separate choices.
        let bulk = Http2Credit::from(Http2RequestWindow::Distant { max_streams: 100 });
        let bulk = bulk.connection(Some(b"h2"));
        assert_eq!((bulk.window(), bulk.streams()), (16 << 20, 100));
        let excess = Http2Credit::from(Http2RequestWindow::Distant { max_streams: 4_096 });
        assert_eq!(excess.connection(Some(b"h2")).streams(), 1_024);
        let ordinary = Http2Credit::from(Http2RequestWindow::Full);
        assert_eq!(ordinary.connection(Some(b"h2")).window(), 1 << 20);
    }

    /// A caller opens streams with plenty of credit and never reads its
    /// socket. Each stream may then hold one send buffer and no more.
    #[tokio::test(start_paused = true)]
    async fn a_caller_that_never_reads_holds_one_small_buffer_for_each_stream() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;

        const STREAMS: usize = 8;
        const CHUNK: usize = 16 * 1024;
        const SOCKET: usize = 64 * 1024;
        let taken = Arc::new(AtomicUsize::new(0));
        let app = {
            let taken = Arc::clone(&taken);
            Router::new().fallback(move || {
                let taken = Arc::clone(&taken);
                async move {
                    axum::body::Body::from_stream(futures_util::stream::repeat_with(move || {
                        taken.fetch_add(CHUNK, Ordering::Relaxed);
                        Ok::<_, std::convert::Infallible>(bytes::Bytes::from_static(&[7; CHUNK]))
                    }))
                }
            })
        };
        let (mut client, server) = tokio::io::duplex(SOCKET);
        let task = tokio::spawn(serve_authenticated_io(
            server,
            app,
            HttpPeer::Direct(None, Http2RequestWindow::Full.into()),
            CancellationToken::new(),
            ListenerTimeouts::default(),
            None,
            ServeIoOptions::default(),
        ));
        let mut request = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        // SETTINGS with a 64 MiB window for each stream, then a
        // WINDOW_UPDATE of 1 GiB for the connection.
        request.extend(b"\0\0\x06\x04\0\0\0\0\0\0\x04");
        request.extend((64_u32 << 20).to_be_bytes());
        request.extend(b"\0\0\x04\x08\0\0\0\0\0");
        request.extend((1_u32 << 30).to_be_bytes());
        for stream in 0..STREAMS {
            // HEADERS: GET, https, / and an authority of one letter.
            request.extend(b"\0\0\x06\x01\x05");
            request.extend(u32::try_from(2 * stream + 1).unwrap().to_be_bytes());
            request.extend(b"\x82\x87\x84\x41\x01a");
        }
        client.write_all(&request).await.unwrap();
        // Paused time moves on only once the server can do nothing more.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let held = taken.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(taken.load(Ordering::Relaxed), held, "it stays bounded");
        // One chunk more for each stream, and what the socket itself took.
        let bound = STREAMS * (H2_STREAM_SEND_BUFFER + CHUNK) + SOCKET + CHUNK;
        assert!(held <= bound, "{held} bytes held, at most {bound} expected");
        assert!(held >= STREAMS * CHUNK, "every stream started: {held}");
        drop(client);
        let _ = task.await.unwrap();
    }

    #[tokio::test]
    async fn a_paused_http2_upload_leaves_connection_credit_for_another_stream()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use axum::{body::Body, routing::post};
        use bytes::Bytes;
        use http_body_util::{BodyExt, Full};
        use hyper_util::rt::{TokioExecutor, TokioIo};

        const MIB: usize = 1024 * 1024;
        let (client, server) = tokio::io::duplex(64 * 1024);
        let cancel = CancellationToken::new();
        let started = CancellationToken::new();
        let release = CancellationToken::new();
        let pause = {
            let started = started.clone();
            let release = release.clone();
            move |body: Body| async move {
                started.cancel();
                release.cancelled().await;
                body.collect().await.unwrap().to_bytes().len().to_string()
            }
        };
        let app = Router::new().route("/paused", post(pause)).route(
            "/active",
            post(|body: Bytes| async move { body.len().to_string() }),
        );
        let task = tokio::spawn(serve_authenticated_io(
            server,
            app,
            HttpPeer::Direct(None, Http2RequestWindow::Shared.into()),
            cancel.clone(),
            ListenerTimeouts::default(),
            None,
            ServeIoOptions::default(),
        ));
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
                .await?;
        let driver = tokio::spawn(connection);
        let upload = |path: &str, len| {
            http::Request::post(format!("https://relay.test/{path}"))
                .body(Full::new(Bytes::from(vec![9; len])))
        };
        let bound = Duration::from_secs(5);
        let paused = sender.send_request(upload("paused", 2 * MIB)?);
        timeout(bound, started.cancelled()).await?;
        let active = sender.send_request(upload("active", MIB)?);
        let response = timeout(bound, active).await??;
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.into_body().collect().await?.to_bytes(),
            MIB.to_string()
        );
        release.cancel();
        let response = timeout(bound, paused).await??;
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.into_body().collect().await?.to_bytes(),
            (2 * MIB).to_string()
        );
        drop(sender);
        cancel.cancel();
        timeout(bound, task).await???;
        timeout(bound, driver).await???;
        Ok(())
    }

    /// The served-connection phases: every legal transition, and every
    /// event a phase has no transition for is refused.
    #[test]
    fn served_connection_phase_transition_table() {
        use ServedConnectionEvent::{FirstRequest, Turnover};
        use ServedConnectionPhase::{GoingAway, PreRequest, Serving};
        assert_eq!(PreRequest.on_event(FirstRequest), Ok(Serving));
        // Turnover is raised by a response, so it implies the first request.
        assert_eq!(PreRequest.on_event(Turnover), Ok(GoingAway));
        assert_eq!(Serving.on_event(Turnover), Ok(GoingAway));
        assert_eq!(Serving.on_event(FirstRequest), Err(IllegalPhaseEvent));
        assert_eq!(GoingAway.on_event(FirstRequest), Err(IllegalPhaseEvent));
        assert_eq!(GoingAway.on_event(Turnover), Err(IllegalPhaseEvent));
        assert!(PreRequest.awaits_goaway() && Serving.awaits_goaway());
        assert!(!GoingAway.awaits_goaway());
    }

    /// The over-capacity refusal closes once, on either event.
    #[test]
    fn refusal_phase_transition_table() {
        use RefusalEvent::{FirstRequest, ListenerCancelled};
        use RefusalPhase::{Answering, Closing};
        assert_eq!(Answering.on_event(ListenerCancelled), Ok(Closing));
        assert_eq!(Answering.on_event(FirstRequest), Ok(Closing));
        assert_eq!(Closing.on_event(ListenerCancelled), Err(IllegalPhaseEvent));
        assert_eq!(Closing.on_event(FirstRequest), Err(IllegalPhaseEvent));
    }

    fn test_server_config() -> Arc<rustls::ServerConfig> {
        let builder = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 is supported by the test provider")
        .with_no_client_auth();
        Arc::new(
            builder.with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new())),
        )
    }

    /// M6-C52: certificate refusals on either side get a fixed label that is
    /// logged at the default level; every other handshake failure -- a
    /// scanner, a load balancer's bare TCP close -- gets none and stays at
    /// debug.  The labels are the only thing logged, so no certificate
    /// content can reach the line.
    /// Review of M6-C52: a peer that presents no client certificate, as fast
    /// as it likes, gets at most the limiter's burst of lines per window.
    #[test]
    fn tls_refusal_lines_are_rate_limited() {
        let limiter = crate::log_limit::RefusalLogLimiter::new(5, Duration::from_secs(60));
        let written = (0..500)
            .filter(|_| log_tls_refusal(&limiter, "device", "client_certificate_missing"))
            .count();
        assert_eq!(written, 5);
    }

    #[test]
    fn only_certificate_refusals_are_labelled_for_the_default_log() {
        use rustls::{AlertDescription, CertificateError, Error};
        let io = |error: Error| std::io::Error::new(std::io::ErrorKind::InvalidData, error);
        for (error, label) in [
            (Error::NoCertificatesPresented, "client_certificate_missing"),
            (
                Error::InvalidCertificate(CertificateError::Expired),
                "client_certificate_expired",
            ),
            (
                Error::InvalidCertificate(CertificateError::NotValidYet),
                "client_certificate_not_yet_valid",
            ),
            (
                Error::InvalidCertificate(CertificateError::UnknownIssuer),
                "client_certificate_unknown_issuer",
            ),
            (
                Error::AlertReceived(AlertDescription::UnknownCA),
                "peer_refused_server_certificate_unknown_ca",
            ),
            (
                Error::AlertReceived(AlertDescription::BadCertificate),
                "peer_refused_server_certificate",
            ),
        ] {
            assert_eq!(tls_refusal_label(&io(error)), Some(label), "{label}");
        }
        for unlabelled in [
            io(Error::AlertReceived(AlertDescription::ProtocolVersion)),
            io(Error::DecryptError),
            std::io::Error::from(std::io::ErrorKind::UnexpectedEof),
            std::io::Error::other("not a rustls error"),
        ] {
            assert_eq!(tls_refusal_label(&unlabelled), None, "{unlabelled:?}");
        }
    }

    #[tokio::test]
    async fn invalid_listener_timeouts_return_and_release_listener() {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind invalid-timeout test listener");
        let address = listener.local_addr().expect("listener address");
        let server = tokio::spawn(serve_with_listener_options(
            listener,
            Router::new(),
            test_server_config(),
            CancellationToken::new(),
            AcceptedSocketOptions::default(),
            ListenerTimeouts {
                pre_request_timeout: Duration::ZERO,
                ..ListenerTimeouts::default()
            },
        ));

        let error = timeout(Duration::from_secs(1), server)
            .await
            .expect("invalid timeout did not fail before the deadline")
            .expect("invalid-timeout supervisor task panicked")
            .expect_err("invalid timeout unexpectedly started the listener");
        assert!(matches!(
            error,
            TransportError::InvalidListenerTimeouts {
                field: "pre_request_timeout",
                ..
            }
        ));

        // Five seconds, not one: Windows answers a connect to a closed
        // loopback port only after retrying the refused SYN (about two
        // seconds), where Unix refuses at once. The assertion below is what
        // can fail; this bound only keeps the check from hanging.
        let connection = timeout(Duration::from_secs(5), TcpStream::connect(address))
            .await
            .expect("released listener connection check timed out");
        assert!(
            connection.is_err(),
            "listener remained reachable after timeout validation failure"
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn loopback_send_hint_preserves_other_listeners_and_explicit_options() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(bind).await.expect("bind");
            let caller = TcpStream::connect(listener.local_addr().expect("address"))
                .await
                .expect("connect");
            let (socket, peer) = listener.accept().await.expect("accept");
            let tcp = SockRef::from(&socket);
            let explicit = 192 * 1024;
            let remote = "192.0.2.1:443".parse().expect("documentation address");
            for (role, addr, bytes, expected) in [
                (None, peer, None, explicit),
                (Some("device"), peer, None, explicit),
                (Some("consumer"), remote, None, explicit),
                (Some("consumer"), peer, None, LOOPBACK_CALLER_SEND_BYTES),
                (Some("consumer"), peer, Some(96 * 1024), 96 * 1024),
            ] {
                tcp.set_send_buffer_size(explicit)
                    .expect("initial send buffer");
                let diagnostics = AcceptedSocketDiagnostics::new();
                let options = AcceptedSocketOptions {
                    listener: role,
                    send_buffer_bytes: bytes,
                    diagnostics: Some(diagnostics.clone()),
                    ..Default::default()
                };
                configure_accepted_socket(&socket, &options, addr).expect("accepted socket");
                assert_eq!(tcp.send_buffer_size().expect("SO_SNDBUF"), expected);
                assert_eq!(diagnostics.last_send_buffer_bytes(), Some(expected));
            }
            // No diagnostics on the normal HTTP fast path.
            let options = AcceptedSocketOptions {
                listener: Some("consumer"),
                ..Default::default()
            };
            configure_accepted_socket(&socket, &options, peer).expect("no diagnostics");
            assert_eq!(
                tcp.send_buffer_size().expect("send buffer"),
                LOOPBACK_CALLER_SEND_BYTES
            );
            drop(caller);
        }
    }

    /// Every Linux kernel offers Reno to every process.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn accepted_sockets_use_the_chosen_congestion_controller() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let address = listener.local_addr().expect("address");
        let _caller = TcpStream::connect(address).await.expect("connect");
        let (accepted, peer) = listener.accept().await.expect("accept");
        let current = || {
            let name = SockRef::from(&accepted).tcp_congestion().expect("name");
            String::from_utf8_lossy(&name)
                .trim_end_matches('\0')
                .to_owned()
        };
        let choose = |congestion| {
            let options = AcceptedSocketOptions {
                congestion,
                ..Default::default()
            };
            configure_accepted_socket(&accepted, &options, peer).expect("still served");
        };
        choose(Some("reno"));
        assert_eq!(current(), "reno");
        for kept in [Some("no-such-control"), None] {
            choose(kept);
            assert_eq!(current(), "reno", "a refusal changes nothing");
        }
    }

    #[tokio::test]
    async fn a_silent_caller_is_asked_whether_it_is_still_there() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let address = listener.local_addr().expect("address");
        for (name, asked) in [("consumer", true), ("device", false)] {
            let _client = TcpStream::connect(address).await.expect("connect");
            let (stream, peer) = listener.accept().await.expect("accept");
            let options = AcceptedSocketOptions {
                listener: Some(name),
                ..AcceptedSocketOptions::default()
            };
            configure_accepted_socket(&stream, &options, peer).expect("configured");
            assert_eq!(SockRef::from(&stream).keepalive().expect("read"), asked);
        }
    }

    #[tokio::test]
    async fn accepted_socket_send_buffer_option_is_observed_after_accept() {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind transport test listener");
        let address = listener.local_addr().expect("listener address");
        let cancel = CancellationToken::new();
        let diagnostics = AcceptedSocketDiagnostics::new();
        let server = tokio::spawn(serve_with_socket_options(
            listener,
            Router::new(),
            test_server_config(),
            cancel.clone(),
            AcceptedSocketOptions {
                send_buffer_bytes: Some(TEST_SEND_BUFFER_BYTES),
                diagnostics: Some(diagnostics.clone()),
                listener: None,
                capacity: ListenerCapacity::default(),
                turnover: None,
                strangers_make_room: false,
                stop_accepting: None,
                congestion: None,
                tcp_start: TcpStart::default(),
            },
        ));

        let client = TcpStream::connect(address)
            .await
            .expect("connect accepted-socket test client");
        let effective = timeout(Duration::from_secs(1), async {
            loop {
                if let Some(bytes) = diagnostics.last_send_buffer_bytes() {
                    break bytes;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("accepted socket was not configured before the deadline");
        assert!(
            effective > 0,
            "platform returned an empty effective send-buffer sample"
        );

        cancel.cancel();
        drop(client);
        let result = timeout(Duration::from_secs(1), server)
            .await
            .expect("transport supervisor did not join after cancellation")
            .expect("transport supervisor task panicked");
        assert!(result.is_ok(), "cancellation returned an error: {result:?}");
    }

    /// Task row M6-C124: every accepted socket has `TCP_NODELAY` set, with no
    /// socket option requested — the listener default, which is what the
    /// relay's consumer and device listeners use.
    #[tokio::test]
    async fn accepted_sockets_have_nodelay_set_by_default() {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind nodelay test listener");
        let address = listener.local_addr().expect("listener address");
        let cancel = CancellationToken::new();
        let diagnostics = AcceptedSocketDiagnostics::new();
        let server = tokio::spawn(serve_with_socket_options(
            listener,
            Router::new(),
            test_server_config(),
            cancel.clone(),
            AcceptedSocketOptions {
                send_buffer_bytes: None,
                diagnostics: Some(diagnostics.clone()),
                listener: None,
                capacity: ListenerCapacity::default(),
                turnover: None,
                strangers_make_room: false,
                stop_accepting: None,
                congestion: None,
                tcp_start: TcpStart::default(),
            },
        ));

        let mut clients = Vec::new();
        for _ in 0..3 {
            clients.push(
                TcpStream::connect(address)
                    .await
                    .expect("connect nodelay test client"),
            );
        }
        let counts = timeout(Duration::from_secs(5), async {
            loop {
                let (set, unset) = diagnostics.nodelay_counts();
                if set + unset >= 3 {
                    break (set, unset);
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("accepted sockets were not observed before the deadline");
        assert_eq!(
            counts,
            (3, 0),
            "every accepted socket must have TCP_NODELAY set (set, unset)"
        );

        cancel.cancel();
        drop(clients);
        let result = timeout(Duration::from_secs(1), server)
            .await
            .expect("transport supervisor did not join after cancellation")
            .expect("transport supervisor task panicked");
        assert!(result.is_ok(), "cancellation returned an error: {result:?}");
    }

    /// M6-C124 with M6-C153: a connection accepted into the over-capacity
    /// refusal margin (answered `503 CONNECTION_LIMIT`, not served) gets
    /// `TCP_NODELAY` too.  With a limit of one, the second connection is
    /// refused; both must be counted as set.
    #[tokio::test]
    async fn a_connection_refused_for_capacity_has_nodelay_set() {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind refused-nodelay test listener");
        let address = listener.local_addr().expect("listener address");
        let cancel = CancellationToken::new();
        let diagnostics = AcceptedSocketDiagnostics::new();
        let server = tokio::spawn(serve_with_socket_options(
            listener,
            Router::new(),
            test_server_config(),
            cancel.clone(),
            AcceptedSocketOptions {
                send_buffer_bytes: None,
                diagnostics: Some(diagnostics.clone()),
                listener: None,
                capacity: ListenerCapacity {
                    max_connections: 1,
                    refusal_margin: 1,
                    ..ListenerCapacity::default()
                },
                turnover: None,
                strangers_make_room: false,
                stop_accepting: None,
                congestion: None,
                tcp_start: TcpStart::default(),
            },
        ));

        let served = TcpStream::connect(address)
            .await
            .expect("connect the served client");
        // The served connection holds the only permit before the next arrives.
        timeout(Duration::from_secs(5), async {
            while diagnostics.nodelay_counts().0 + diagnostics.nodelay_counts().1 < 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the served connection was not accepted before the deadline");
        let refused = TcpStream::connect(address)
            .await
            .expect("connect the over-capacity client");
        let counts = timeout(Duration::from_secs(5), async {
            loop {
                let (set, unset) = diagnostics.nodelay_counts();
                if diagnostics.capacity_refusals() >= 1 && set + unset >= 2 {
                    break (set, unset);
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the over-capacity connection was not accepted before the deadline");
        assert_eq!(
            diagnostics.capacity_refusals(),
            1,
            "the second connection is refused"
        );
        assert_eq!(
            counts,
            (2, 0),
            "the served and the refused socket must both have TCP_NODELAY set (set, unset)"
        );

        cancel.cancel();
        drop((served, refused));
        let result = timeout(Duration::from_secs(5), server)
            .await
            .expect("transport supervisor did not join after cancellation")
            .expect("transport supervisor task panicked");
        assert!(result.is_ok(), "cancellation returned an error: {result:?}");
    }

    #[tokio::test]
    async fn invalid_accepted_socket_option_returns_and_releases_listener() {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind invalid-option test listener");
        let address = listener.local_addr().expect("listener address");
        let server = tokio::spawn(serve_with_socket_options(
            listener,
            Router::new(),
            test_server_config(),
            CancellationToken::new(),
            AcceptedSocketOptions {
                send_buffer_bytes: Some(0),
                diagnostics: None,
                listener: None,
                capacity: ListenerCapacity::default(),
                turnover: None,
                strangers_make_room: false,
                stop_accepting: None,
                congestion: None,
                tcp_start: TcpStart::default(),
            },
        ));

        let error = timeout(Duration::from_secs(1), server)
            .await
            .expect("invalid option did not fail before the deadline")
            .expect("invalid-option supervisor task panicked")
            .expect_err("invalid option unexpectedly started the listener");
        assert!(matches!(
            error,
            TransportError::InvalidSocketConfiguration { requested_bytes: 0 }
        ));

        // Five seconds, not one: Windows answers a connect to a closed
        // loopback port only after retrying the refused SYN (about two
        // seconds), where Unix refuses at once. The assertion below is what
        // can fail; this bound only keeps the check from hanging.
        let connection = timeout(Duration::from_secs(5), TcpStream::connect(address))
            .await
            .expect("released listener connection check timed out");
        assert!(
            connection.is_err(),
            "listener remained reachable after configuration failure"
        );
    }
}

#[cfg(test)]
mod accept_error_tests {
    use super::*;

    /// The accept-error line is rate limited per class like the TLS lines.
    #[test]
    fn accept_error_lines_are_rate_limited() {
        let limiter = crate::log_limit::RefusalLogLimiter::new(3, Duration::from_secs(60));
        let written = (0..100)
            .filter(|_| {
                log_accept_error(&limiter, "consumer", "process_file_descriptors_exhausted")
            })
            .count();
        assert_eq!(written, 3);
    }

    /// M6-C156: a certificate refusal on an over-capacity connection is logged
    /// through the same labelled, rate-limited path as on a served one.  The
    /// limiter admits one line, so the refusal consuming it is observable: a
    /// further admit for the same label is suppressed.  Red before the fix,
    /// which returned without logging.
    #[tokio::test]
    async fn refused_connection_tls_failure_uses_the_tls_refusal_log() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};

        let server_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("server key");
        let mut server_params = CertificateParams::default();
        server_params
            .subject_alt_names
            .push(SanType::DnsName("localhost".try_into().expect("name")));
        let server_cert = server_params.self_signed(&server_key).expect("server cert");
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("ca key");
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).expect("client ca");
        let server_config = crate::load_server_config_from_pem(
            server_cert.pem().as_bytes(),
            server_key.serialize_pem().as_bytes(),
            Some(ca_cert.pem().as_bytes()),
        )
        .expect("mTLS server config");
        let roots = crate::require_root_certificates(server_cert.pem().as_bytes()).expect("roots");
        let client_config = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let address = listener.local_addr().expect("address");
        let client = tokio::spawn(async move {
            let tcp = TcpStream::connect(address).await?;
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(client_config))
                .connect("localhost".try_into().expect("name"), tcp)
                .await?;
            // TLS 1.3 completes on the client first; reading surfaces the
            // server's refusal of the missing certificate.
            let _ = tokio::io::AsyncReadExt::read(&mut tls, &mut [0_u8; 1]).await;
            Ok::<(), std::io::Error>(())
        });
        let (stream, _) = listener.accept().await.expect("accept");

        let limiter = crate::log_limit::RefusalLogLimiter::new(1, Duration::from_secs(60));
        refuse_connection(
            stream,
            TlsAcceptor::from(server_config),
            CancellationToken::new(),
            Duration::from_secs(5),
            ListenerTimeouts::default(),
            "device",
            &limiter,
        )
        .await;
        let _ = client.await;

        assert_eq!(
            limiter.admit("client_certificate_missing"),
            None,
            "the over-capacity certificate refusal did not reach the TLS refusal log"
        );
    }
}
